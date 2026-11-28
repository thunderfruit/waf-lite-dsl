# Manual de WAF-Lite

Este manual explica **para qué sirve cada parte** del proyecto: qué hace, cómo se usa y qué esperar de ella. Para una
vista rápida está el [README](README.md); aquí está el detalle. Todo se verificó contra el código de la versión `v1.0`.

## Contenido

1. [Qué es WAF-Lite y para quién](#1-qué-es-waf-lite-y-para-quién)
2. [Inicio rápido](#2-inicio-rápido)
3. [Mapa del repositorio: para qué sirve cada carpeta y archivo](#3-mapa-del-repositorio)
4. [Línea de comandos](#4-línea-de-comandos)
5. [El lenguaje de reglas](#5-el-lenguaje-de-reglas)
6. [Cómo decide el motor](#6-cómo-decide-el-motor)
7. [Aprendizaje del tráfico normal](#7-aprendizaje-del-tráfico-normal)
8. [Interfaz web](#8-interfaz-web)
9. [Evaluación y scripts](#9-evaluación-y-scripts)
10. [Datos y conjuntos de datos](#10-datos-y-conjuntos-de-datos)
11. [Pruebas, calidad y CI](#11-pruebas-calidad-y-ci)
12. [Límites y seguridad](#12-límites-y-seguridad)
13. [Solución de problemas](#13-solución-de-problemas)
14. [Glosario](#14-glosario)

---

## 1. Qué es WAF-Lite y para quién

WAF-Lite es un analizador de **logs de acceso HTTP y peticiones HTTP crudas** que decide, para cada petición, si parece un
ataque y **explica por qué**. Tiene su propio lenguaje de reglas (parecido al de Snort o ModSecurity) y verifica la
inyección SQL con una **gramática**: una entrada es un ataque si cambia la estructura sintáctica de la consulta.

Está hecho como un compilador en etapas, en Java, con JFlex (lexers) y JavaCUP (parsers LALR):

```
texto -> tokens -> árbol (AST) -> chequeo semántico -> motor de detección -> alertas y reporte
```

**Sirve para:**

- Revisar un log de acceso (Apache/Nginx) o un archivo de peticiones crudas y obtener alertas con regla, campo y puntaje.
- Escribir reglas propias y comprobar que son válidas (errores con línea y columna).
- Medir un detector contra un conjunto etiquetado (TPR, FPR, precisión, F1) y comparar con otros detectores.
- Enseñar cómo funcionan lexers, parsers y gramáticas aplicados a un problema real de seguridad.

**No sirve para** (por diseño): bloquear tráfico en línea, capturar paquetes, descifrar TLS ni analizar IPv6. El análisis es
**offline y por lotes**; el veredicto `BLOCK` es una etiqueta del reporte, no una acción real (ver [sección 12](#12-límites-y-seguridad)).

Quién lo usa: un analista de seguridad o un estudiante que quiere ver *por qué* se marcó una petición, sin depender de un
modelo opaco ni de una licencia.

---

## 2. Inicio rápido

### Requisitos

- **JDK 17 o superior** (el código compila con `release 17`; la CI prueba con 17 y 21).
- No hace falta instalar Maven: se usa el envoltorio `./mvnw`.
- Para regenerar lexers y parsers (solo si se edita `spec/`): `jflex` y `cup` instalados (Fedora: `dnf install jflex java_cup`).

### Compilar y probar

```bash
./mvnw verify          # compila, ejecuta las 64 pruebas, mide la cobertura (exige 70 % en lexer, parser y semántica)
./mvnw -q package -DskipTests   # solo compilar y empaquetar
```

### Tres formas de usarlo

```bash
CP="target/classes:lib/java_cup-runtime.jar"

# 1) Analizar un log de ejemplo con las reglas de ejemplo
java -cp "$CP" waflite.Main --rules data/samples/sample.rules --log data/samples/access-attacks.log

# 2) Abrir la interfaz web local (compila, arranca y abre el navegador)
scripts/serve.sh

# 3) Con el jar ejecutable (desde la carpeta del proyecto)
java -jar target/waf-lite-1.0.0.jar --rules data/samples/sample.rules --log data/samples/access-attacks.log
```

Resultado esperado del primer comando: 6 peticiones analizadas, 1 línea mal formada reportada, 4 con `ALERT` y 2 con `BLOCK`.
La petición 3 (`1/**/UnIoN/**/SeLeCt/**/1,2`) solo la detecta la verificación por gramática.

---

## 3. Mapa del repositorio

### Raíz

| Archivo o carpeta | Para qué sirve |
| --- | --- |
| `README.md` | Presentación breve, comandos y estructura |
| `MANUAL.md` | Este manual |
| `pom.xml` | Construcción con Maven: dependencias, pruebas, cobertura y el jar ejecutable (`Main-Class` y `Class-Path` a `lib/`). Versión 1.0.0 |
| `mvnw`, `mvnw.cmd`, `.mvn/` | Envoltorio de Maven (Linux/macOS y Windows): no hay que instalar Maven |
| `generar.sh` | Regenera los lexers y parsers desde `spec/` (necesita `jflex` y `cup`; CUP aborta si hay algún conflicto) |
| `lib/java_cup-runtime.jar` | Biblioteca de ejecución de los parsers (copia de la dependencia de Maven); el jar y los comandos `java -cp` la usan |
| `.github/workflows/ci.yml` | Integración continua: compila y prueba con JDK 17 y 21 en cada push a `main` y en cada pull request |
| `.editorconfig`, `.gitignore` | Formato del código y archivos que no se versionan (resultados, datasets, `target/`, `dist/`) |

### `spec/`: las especificaciones (lo único que se edita para cambiar un lexer o parser)

| Archivo | Para qué sirve |
| --- | --- |
| `rules.flex` | Lexer del lenguaje de reglas (palabras clave, IP, CIDR, números, cadenas, comentarios) |
| `rules.cup` | Gramática LALR del lenguaje de reglas y mensajes de error con línea, columna y tokens esperados |
| `httplog.flex` | Lexer de logs de acceso (formato combinado y común), con estados léxicos por campo |
| `rawhttp.flex` | Lector de peticiones HTTP crudas del formato de CSIC 2010 (cabeceras y cuerpo) |
| `sql.flex` | Lexer del subconjunto SQL estilo MySQL (sin distinguir mayúsculas; comentarios = espacio) |
| `sql.cup` | Gramática LALR del subconjunto SQL, con precedencias |

El código generado se versiona en `src/main/java`. **Nunca se edita a mano**: se cambia `spec/` y se corre `./generar.sh`.

### `src/main/java/waflite/`: el código

| Paquete | Para qué sirve | Clases principales |
| --- | --- | --- |
| (raíz) | Punto de entrada y unión de las etapas | `Main` (opciones y códigos de salida), `Pipeline` (lee reglas, lee tráfico y llama al motor) |
| `lexer` | Convierte texto en tokens y eventos | `RulesLexer`, `HttpLogLexer`, `RawHttpLexer` (generados); `HttpLogReader`, `RawHttpReader` (arman los eventos); `Urls` (decodificación de URL); `Token`, `HttpEvent`, `ReadResult` |
| `parser` | Convierte los tokens de las reglas en un árbol | `RulesParser` y `RulesSym` (generados), `SymbolNames` |
| `ast` | Árbol de sintaxis de las reglas (registros inmutables con línea y columna) | `RuleFile`, `Rule`, `Address`, `Port`, `Option` (`StringOption`, `NumberOption`, `FlagOption`, `Condition`), `Action`, `Diagnostic` |
| `semantic` | Revisa que las reglas tengan sentido (campos, tipos, identificadores, rangos) | `SemanticChecker` |
| `engine` | Aplica las reglas a cada evento, suma puntajes y aprende del tráfico normal | `DetectionEngine`, `Alert`, `Verdict`, `EventResult`, `FreeTextLearner`, `TrafficProfile`, `Learned`, `Ipv4` |
| `sql` | Verificación de inyección SQL con gramática | `SqlLexer`, `SqlParser`, `SqlSym` (generados), `SqlInjectionCheck`, `SqlSyntax`, `SqlFingerprint`, `SqlVerdict` |
| `report` | Reporte de texto para la consola | `Report` |
| `eval` | Métricas y comparación de detectores | `Evaluator`, `Detectors`, `Metrics` |
| `web` | Interfaz web local: servidor, API JSON y trabajos en segundo plano | `WebServer`, `Service`, `Catalog`, `Json` |

### `src/test/`: las pruebas

Pruebas JUnit 5. Cada una lleva su identificador en `@DisplayName` (por ejemplo `UT-LEX-105`). Las clases de integración
terminan en `IT` (`PipelineIT`, `WebServerIT`). `src/test/resources/golden/` guarda las salidas esperadas (por ejemplo el
árbol de `sample.rules`).

### `data/`: reglas, muestras y conjuntos de datos

| Carpeta | Para qué sirve |
| --- | --- |
| `data/rules/default.rules` | Reglas por defecto (27): firmas de SQLi, XSS, recorrido de rutas, escáneres, CRLF, SSI y archivos sensibles; `sqlcheck` de 5 puntos; y las reglas del perfil (`allowlist`, `valueprofile`), que no marcan nada sin `--learn` |
| `data/rules/sensitive.rules` | Las mismas reglas con `sqlcheck` de 6 puntos (más sensible) y campos de texto libre declarados a mano con `freetext` |
| `data/rules/sensitive-learned.rules` | `sqlcheck` de 6 puntos sin `freetext` declarado: pensado para usarse con `--learn`, que aprende esos campos |
| `data/samples/` | Muestras pequeñas escritas a mano para pruebas y para la demo: `sample.rules`, `access-attacks.log`, `access-benign.log`, `requests-raw.txt` |
| `data/samples/eval/` | Corpus sintético etiquetado (102 ataques y 120 normales) para ejercitar la evaluación; **no es CSIC 2010** |
| `data/datasets/` | Conjuntos de datos descargados: **no se versionan** (ver [sección 10](#10-datos-y-conjuntos-de-datos)) |

### `scripts/`

| Script | Para qué sirve |
| --- | --- |
| `serve.sh` | Compila, arranca la interfaz web y abre el navegador |
| `run-eval.sh` | Ejecuta la evaluación de los cuatro detectores y escribe un CSV |
| `train-size.sh` | Mide cómo cambian los falsos positivos según cuántas peticiones se usan para aprender |
| `label-csic.py` | Etiqueta cada ataque de CSIC 2010 por el contenido de su carga (heurística) |
| `gen-synthetic-corpus.py` | Genera el corpus sintético de `data/samples/eval/` con semilla fija |
| `baseline/` | Baselines para comparar: `libinjection` y `ModSecurity + OWASP CRS` (ver [sección 9](#9-evaluación-y-scripts)) |
| `xlsx_to_access_log.py` | Convierte el libro de Excel de IEEE DataPort a un log de acceso |
| `check-generated.sh` | Comprueba que el código generado coincide con `spec/` y que CUP no tiene conflictos |
| `package.sh` | Genera los archivos de entrega: zip fuente limpio y jar |

### `ui/`

`ui/index.html`: toda la interfaz web (HTML, CSS y JavaScript en un solo archivo, sin bibliotecas). La sirve `waf-lite --serve`.

---

## 4. Línea de comandos

```
waf-lite --rules FILE (--log ACCESS_LOG | --raw REQUESTS) [--alert N] [--block N] [--fingerprint] [--learn NORMAL_TRAFFIC]
waf-lite --eval --rules FILE --benign REQUESTS --attacks REQUESTS [--labels FILE] [--learn NORMAL_REQUESTS] [--out CSV] [--no-timing]
waf-lite --bench LINES --rules FILE
waf-lite --serve [--port N]
```

`waf-lite` es `java -cp "target/classes:lib/java_cup-runtime.jar" waflite.Main` o `java -jar target/waf-lite-1.0.0.jar`.

### Opciones

| Opción | Para qué sirve |
| --- | --- |
| `--rules FILE` | Archivo de reglas (obligatorio salvo con `--serve`). Si tiene errores, no se aplica ninguna regla |
| `--log FILE` | Log de acceso en formato combinado o común (solo parámetros GET: los logs no guardan el cuerpo) |
| `--raw FILE` | Peticiones HTTP crudas (formato de CSIC 2010), con parámetros GET y POST |
| `--alert N`, `--block N` | Umbrales del veredicto. Por omisión 3 y 10. **No se validan**: un valor no numérico da error; uno negativo se acepta tal cual |
| `--fingerprint` | Activa la segunda capa de huellas de tokens (estilo libinjection) en la verificación SQL |
| `--learn FILE` | Aprende del tráfico normal de `FILE` (campos de texto libre, perfil de rutas y de valores). Debe tener el mismo formato que la entrada: log con `--log`, peticiones crudas con `--raw` y `--eval`. Si no se puede leer ninguna petición, termina con error |
| `--eval` | Modo evaluación: compara los detectores sobre un conjunto etiquetado |
| `--benign`, `--attacks` | Archivos de peticiones normales y de ataques para `--eval` |
| `--labels FILE` | Tipo de cada ataque (una línea por ataque, en orden) para tener filas por tipo en el CSV |
| `--out CSV` | Dónde escribir el CSV de `--eval` |
| `--no-timing` | Sin columnas de tiempo, para que dos corridas den el mismo CSV |
| `--bench LINES` | Mide el rendimiento con `LINES` líneas de log generadas (líneas por segundo y memoria) |
| `--serve`, `--port N` | Interfaz web en `127.0.0.1:N` (por omisión 8787). Debe correr desde la carpeta del proyecto |

### Códigos de salida

| Código | Significado |
| --- | --- |
| 0 | Análisis terminado (haya o no alertas) |
| 1 | Error: reglas con errores (`archivo:línea:columna`), archivo ilegible o inexistente, número inválido, `--learn` que no se puede leer |
| 2 | Opciones inválidas o faltantes: se muestra el uso |

### Ejemplo de salida

```
line 3 [ALERT] score 5  GET /products.php?id=1/**/UnIoN/**/SeLeCt/**/1,2
    rule 5001  field param:id  score 5  SQL structure change [ATTACK in id]
malformed input at line 7:14: malformed log line: unexpected 'malformed'
--- summary ---
events analyzed: 6
malformed lines or requests: 1
events with verdict ALERT: 4
events with verdict BLOCK: 2
alerts per rule: 1001=1 1002=1 2001=1 3001=1 4001=2 5001=4
```

Cada petición con alertas muestra su veredicto, el puntaje total y, por regla, qué campo coincidió y con cuántos puntos.

---

## 5. El lenguaje de reglas

Una regla dice qué buscar y cuántos puntos suma:

```
alert http any -> any (msg:"SQLi union select"; uri contains "union select" nocase; score:5; id:1001;)
```

### Forma de una regla

```
ACCIÓN protocolo origen [:puerto] -> destino [:puerto] ( opción; opción; ... )
```

| Parte | Valores | Notas |
| --- | --- | --- |
| Acción | `alert`, `log`, `block` | `alert` suma su puntaje; `log` solo registra (puntaje 0); `block` fuerza el veredicto `BLOCK` |
| Protocolo | `http` | Es lo único que acepta el chequeo semántico |
| Dirección | `any`, una IPv4 (`10.0.0.1`) o un CIDR (`10.0.0.0/8`) | Se valida que los octetos sean 0-255 y el prefijo 0-32 |
| Puerto | `:80`, `:any` | Rango 1-65535 |
| Opciones | ver abajo | **Orden libre; cada una termina con `;`**, también la última |

El destino y el puerto destino **no se evalúan** (los logs de acceso no los guardan). Una regla con origen distinto de `any`
solo coincide si la IP del evento está en ese origen; si el evento no trae IP, no coincide.

### Campos que se pueden mirar (condición `campo contains "texto"`)

| Campo | Qué es |
| --- | --- |
| `uri` | La URL completa de la petición, ya decodificada |
| `method` | El método HTTP |
| `user_agent` | La cabecera `User-Agent` |
| `param` | El valor de cada parámetro GET o POST, ya decodificado |

`contains` busca el texto; `nocase` hace la búsqueda sin distinguir mayúsculas. Una regla con varias condiciones exige que
**se cumplan todas**; el campo que se reporta es el de la primera.

### Opciones

| Opción | Tipo | Para qué sirve |
| --- | --- | --- |
| `msg:"..."` | cadena | Mensaje que se muestra en la alerta |
| `id:N` | número | Identificador de la regla; no se puede repetir. Si falta, la alerta usa `line<N>` (la línea de la regla) |
| `score:N` | número | Puntos que suma (por omisión 1; máximo 100) |
| `campo contains "x" [nocase]` | condición | Ver arriba |
| `sqlcheck` | indicador | Activa la verificación de inyección SQL con gramática sobre los parámetros |
| `freetext:"a,b"` | cadena | Parámetros de texto libre (nombres, direcciones) donde un valor no analizable no es sospechoso. Exige `sqlcheck` |
| `allowlist` | indicador | Avisa si la petición se sale del perfil aprendido (ruta, método o parámetro desconocidos) |
| `valueprofile` | indicador | Avisa si un parámetro conocido trae un carácter que nunca llevó en el entrenamiento |

Una regla necesita **al menos una condición de campo, o `sqlcheck`, `allowlist` o `valueprofile`**. Los comentarios empiezan con `#`.
Dentro de una cadena, `\n` y `\t` son salto y tabulación; cualquier otro `\c` vale `c` (así `\"` y `\\`).

### Errores: lo que verás

```
reglas.rules:1:32: syntax error: found IDENT, expected one of: SEMI
```

Todo error indica **archivo, línea, columna** y un mensaje en lenguaje simple. Un error de sintaxis o semántico detiene la corrida
(código 1) antes de leer el tráfico: aplicar reglas a medias daría resultados engañosos.

---

## 6. Cómo decide el motor

Para cada petición el motor sigue cinco etapas (la interfaz web las muestra como `q0` a `q4`):

1. **Lector HTTP**: separa método, ruta, parámetros (GET y, en peticiones crudas, POST), agente e IP.
2. **Decodificación**: decodifica cada valor de URL hasta que deja de cambiar, con un **máximo de 3 pasadas**. Así `%2527` llega a `'`.
3. **Reglas**: evalúa cada regla sobre el texto ya decodificado y suma el puntaje de las que coinciden.
4. **Gramática SQL** (reglas con `sqlcheck`): verifica cada parámetro.
5. **Veredicto**: según la suma de puntajes.

### Veredicto

| Puntaje total | Veredicto |
| --- | --- |
| menor que `--alert` (3) | `LOG` |
| desde `--alert` hasta antes de `--block` | `ALERT` (el límite inferior es inclusivo) |
| desde `--block` (10) | `BLOCK` |

Una regla con acción `block` que coincide fuerza `BLOCK` sin importar el puntaje. Una regla `log` aporta 0.

### Verificación SQL

El valor de cada parámetro se coloca dentro de plantillas de consulta (número, comilla simple, comilla doble y paréntesis) y
se analiza con la gramática SQL:

| Resultado | Qué significa | Efecto |
| --- | --- | --- |
| `BENIGN` | El valor queda como un solo literal en toda plantilla que parsea | La regla no coincide |
| `ATTACK` | El valor cambia la estructura de la consulta (aparece un `OR`, un `UNION`...) | Coincide con el puntaje completo |
| `SUSPICIOUS` | No parsea en ninguna plantilla (por ejemplo `O'Brien`) | Coincide con la **mitad** del puntaje (mínimo 1) |

En un parámetro de texto libre, `SUSPICIOUS` se ignora y `ATTACK` se mantiene. El comentario `--` solo cuenta con un espacio
o tabulación después (como en MySQL).

**Subconjunto SQL que se reconoce:** `SELECT` (lista, `*`, una tabla, `WHERE`, `ORDER BY`, `LIMIT n`, `UNION [ALL]`), `INSERT INTO ...
VALUES (...)` de una fila, `UPDATE ... SET ... [WHERE]`, `DELETE FROM ... [WHERE]`, `DROP TABLE`, consultas apiladas con `;`,
expresiones con `OR AND NOT = <> < > <= >= LIKE IN IS [NOT] NULL + - * /`, paréntesis y llamadas a función, comentarios `-- `, `#` y
`/* */`, números, cadenas con comilla simple o doble, identificadores con comilla invertida y hexadecimales (`0x41`).
**No parsea:** `JOIN`, `GROUP BY`, `HAVING`, `DISTINCT`, alias con `AS`, subconsultas, `BETWEEN`, varias tablas en `FROM`, `ASC`/`DESC`,
`LIMIT a,b`, `INSERT` de varias filas, `CREATE`, `ALTER`, `TRUNCATE`, variables `@x` y cadenas sin cerrar. Un ataque hecho solo con
esas construcciones queda `SUSPICIOUS` (suma la mitad).

---

## 7. Aprendizaje del tráfico normal

Con `--learn ARCHIVO` el sistema aprende de tráfico **limpio** (sin ataques) tres cosas:

| Qué aprende | Opción de regla | Qué marca después |
| --- | --- | --- |
| **Campos de texto libre** | `sqlcheck` | Un parámetro es de texto libre si la verificación marca como sospechosos al menos 3 de sus valores normales y al menos el 0,1 % de ellos. Allí los valores no analizables se ignoran |
| **Perfil de rutas** | `allowlist` | Ruta desconocida, método no visto en esa ruta o parámetro no visto |
| **Perfil de valores** | `valueprofile` | Un parámetro conocido con un carácter no alfanumérico que nunca llevó |

**Plantillas de ruta.** Una aplicación real tiene identificadores en la URL (`/items/17`, `/files/D0139_foto.jpg`). Si en un mismo lugar de
la ruta aparecen **más de 20 segmentos distintos y al menos la mitad tiene dígitos**, ese lugar se vuelve un comodín `*`. Las rutas fijas y los
nombres sin dígitos (un escáner que prueba rutas) siguen exactos. Los umbrales (20 y la regla de los dígitos) son heurísticas.

**Qué esperar.** El perfil de valores necesita decenas de miles de peticiones de entrenamiento (7,8 % de falsos positivos con 200; 0,12 % con 36 000).
El entrenamiento debe estar limpio: un ataque dentro se vuelve conducta permitida. Hay que reentrenar si la aplicación cambia.
Sin entrenamiento, `allowlist` y `valueprofile` no marcan nada.

---

## 8. Interfaz web

Para revisar cada petición paso a paso sin leer la consola.

```bash
scripts/serve.sh [puerto]         # NO_BROWSER=1 para no abrir el navegador; Ctrl+C la detiene
# o:  java -cp "target/classes:lib/java_cup-runtime.jar" waflite.Main --serve [--port 8787]
```

Se abre `http://127.0.0.1:8787/`. **No se puede abrir `ui/index.html` como archivo suelto**: la página necesita la API del servidor.

### Pantallas

| Pantalla | Para qué sirve |
| --- | --- |
| **Inicio** | Elegir un ejemplo, abrir un archivo (log o peticiones crudas) o pegar una petición |
| **Carga** | Progreso real del trabajo: porcentaje, líneas leídas y veredictos que van saliendo (con botón para cancelar) |
| **Análisis** | Resumen y lista de peticiones (filtro "todos"/"con riesgo", paginación), umbrales, "usar lo aprendido" y exportar el informe como CSV. Con etiquetas, marca cada veredicto como correcto o no |
| **Evento** | Recorrido de una petición por las cinco etapas: campos leídos, decodificación, reglas activadas, gramática SQL y veredicto; la petición aparece con la parte sospechosa resaltada |
| **Reglas** | Editar, validar (errores con línea y columna) y usar reglas; muestra los disparos del último análisis |
| **Aprendizaje** | Aprender campos de texto libre, rutas y valores de tráfico normal; ver y olvidar lo aprendido |
| **Resultados** | Evaluación en vivo sobre un conjunto etiquetado (cuatro detectores), o resultados guardados de `results/` |
| **Alcance** | Qué acepta, qué analiza, qué no, y el subconjunto de SQL |

### Ejemplos incluidos

| Ejemplo | Origen | Etiquetas |
| --- | --- | --- |
| Ataques en un log de acceso | `data/samples/access-attacks.log` | No |
| Tráfico normal en un log | `data/samples/access-benign.log` | No |
| Tres peticiones crudas | `data/samples/requests-raw.txt` | No |
| Conjunto pequeño etiquetado | `data/samples/eval/` | Sí (102 ataques) |
| CSIC 2010: 200 normales y 200 anómalas | `data/datasets/csic2010/` (prueba) | Sí |
| CSIC 2010: prueba completa | `data/datasets/csic2010/` (prueba) | Sí |

Si faltan los archivos de CSIC (no se versionan), esos dos ejemplos aparecen desactivados.

### API (para quien quiera automatizar)

Las entradas son formularios (`application/x-www-form-urlencoded`) y las respuestas son JSON. **Todo POST lleva la cabecera `X-WafLite: 1`.**

| Llamada | Para qué sirve |
| --- | --- |
| `GET /api/meta` | Reglas, ejemplos, fuentes de aprendizaje, conjuntos de evaluación, resultados guardados y lo aprendido |
| `GET /api/rules/file?name=` | Texto de un archivo de `data/rules` |
| `POST /api/rules/validate` (`rulesText`) | Valida reglas: lista de reglas o errores con línea y columna |
| `POST /api/analyze` (`example` o `input`+`mode`, `rules` o `rulesText`, `alert`, `block`, `learned`) | Inicia un análisis |
| `POST /api/eval` (`set`, opciones de reglas) | Inicia la evaluación de los cuatro detectores |
| `POST /api/learn` (`source`), `POST /api/learn/clear` | Aprende de tráfico normal u olvida lo aprendido |
| `GET /api/jobs/{id}` | Estado, porcentaje y fase |
| `GET /api/jobs/{id}/summary` | Resumen del análisis, filas de la evaluación o lo aprendido |
| `GET /api/jobs/{id}/events?filter=all\|risk&offset=&limit=` | Una página de la lista (máximo 500) |
| `GET /api/jobs/{id}/event?index=` | Detalle de un evento |
| `POST /api/jobs/{id}/cancel` | Cancela el trabajo |
| `GET /api/results/file?name=` | Un CSV de `results/` como filas |

Errores: `400` con `{"error": ...}` (las reglas con errores incluyen `errors` con línea y columna), `403` para un `Host` ajeno o un POST sin la
cabecera, `413` si el cuerpo pasa de 64 MB.

### Seguridad de la interfaz

- Solo escucha en `127.0.0.1`; **sin autenticación ni TLS**, así que no debe exponerse a una red.
- La cabecera `Host` debe ser la local (contra DNS rebinding) y todo POST lleva `X-WafLite: 1` (una página ajena no puede enviarla sin un permiso CORS que el servidor nunca da).
- Los nombres de archivo de la petición solo eligen ejemplos y archivos de reglas conocidos, nunca otras rutas.
- Corre un trabajo a la vez; guarda en memoria los últimos ocho y un modelo aprendido. Un archivo abierto desde el navegador no puede pasar de unos 60 MB.

---

## 9. Evaluación y scripts

### Evaluar un detector: `scripts/run-eval.sh`

Compara cuatro detectores sobre un conjunto etiquetado y escribe un CSV con las columnas
`method, attack_type, tp, fp, tn, fn, tpr, fpr, precision, f1`:

| Detector (`method`) | Qué es |
| --- | --- |
| `a_blacklist` | Lista negra simple de palabras clave (línea base) |
| `rules_only` | Solo las reglas de firmas |
| `grammar_only` | Solo la verificación por gramática SQL |
| `rules_plus_grammar` | Reglas y gramática juntas (con lo aprendido si se pasa `--learn`) |

```bash
scripts/run-eval.sh                                  # corpus sintético; escribe results/e1.csv
scripts/run-eval.sh --rules data/rules/sensitive-learned.rules \
    --benign data/datasets/csic2010/normalTrafficTest.txt \
    --attacks data/datasets/csic2010/anomalousTrafficTest.txt \
    --labels data/datasets/csic2010/attacks.labels \
    --learn data/datasets/csic2010/normalTrafficTraining.txt \
    --out results/mi_corrida.csv
```

Opciones: `--rules`, `--benign`, `--attacks`, `--labels`, `--learn`, `--out`. Una petición es positiva si su veredicto es `ALERT` o `BLOCK`.
Las definiciones: `TPR = TP/(TP+FN)`, `FPR = FP/(FP+TN)`, `precisión = TP/(TP+FP)`, `F1 = 2·precisión·TPR/(precisión+TPR)`.
Dos corridas con la misma entrada dan el mismo CSV.

### Resto de scripts

| Script | Cómo se usa | Para qué sirve |
| --- | --- | --- |
| `scripts/serve.sh [puerto]` | `NO_BROWSER=1 scripts/serve.sh` | Interfaz web con un solo comando |
| `scripts/train-size.sh RULES` | `scripts/train-size.sh data/rules/sensitive-learned.rules` | Falsos positivos y TPR según el tamaño del entrenamiento (50, 200, 1 000, 5 000, 10 000 y todo) |
| `scripts/label-csic.py` | `python3 scripts/label-csic.py anomalousTrafficTest.txt > attacks.labels` | Etiqueta cada ataque de CSIC (`sqli`, `xss`, `traversal`, `ssi_cmd`, `crlf`, `other`) por su carga. **Es una heurística**, no una clasificación oficial |
| `scripts/gen-synthetic-corpus.py` | `python3 scripts/gen-synthetic-corpus.py` | Regenera el corpus sintético con semilla fija |
| `scripts/xlsx_to_access_log.py` | `python3 -I scripts/xlsx_to_access_log.py libro.xlsx salida.log` | Convierte el libro de IEEE DataPort a un log (necesita `openpyxl`, en un entorno virtual). Sus etiquetas **no son de ataque** |
| `scripts/check-generated.sh` | `scripts/check-generated.sh` | Verifica que lo versionado coincide con `spec/` |
| `scripts/package.sh [ref]` | `scripts/package.sh v1.0` | Crea `dist/` con el zip fuente (solo archivos versionados) y el jar |
| `./generar.sh` | `./generar.sh` | Regenera lexers y parsers tras editar `spec/` |
| `--bench` | `java -cp "$CP" waflite.Main --bench 1000000 --rules data/rules/default.rules` | Rendimiento: líneas por segundo y memoria |

### Baselines (para comparar con otros detectores)

**libinjection** (SQLi y XSS):

```bash
git clone https://github.com/libinjection/libinjection /ruta/libinjection        # probado con v4.0.0 y v4.0.3 (resultados idénticos)
cc -O2 -w -I /ruta/libinjection/src scripts/baseline/libinjection_check.c \
   /ruta/libinjection/src/libinjection_{sqli,xss,html5}.c -o libinjection_check
python3 -I scripts/baseline/baseline_libinjection.py ./libinjection_check 3 BENIGN.txt ATTACKS.txt salida.csv ETIQUETAS
```

El `3` es el número de pasadas de decodificación (1 = lo que hace un WAF típico). El programa en C recibe cada valor en hexadecimal por la
entrada estándar y devuelve 1 o 0.

**ModSecurity + OWASP CRS** (Fedora: `dnf install libmodsecurity libmodsecurity-devel mod_security_crs`):

```bash
cc -O2 scripts/baseline/modsecurity_check.c -lmodsecurity -o modsecurity_check
python3 -I scripts/baseline/baseline_modsecurity.py ./modsecurity_check 1 BENIGN.txt ATTACKS.txt salida.csv ETIQUETAS
```

El `1` es el nivel de paranoia (1 a 4). Con `2:920451` se quita una regla de CRS (el CSV queda con el sufijo `_minus920451`). El programa carga CRS
en memoria y procesa cada petición **sin levantar ningún servidor**. Nota: en CSIC 2010, paranoia 2 bloquea todo el tráfico normal por la regla 920451
(prohíbe la cabecera `Accept-Charset`, que trae todo CSIC).

---

## 10. Datos y conjuntos de datos

`data/datasets/` **no se versiona** (están en `.gitignore`). Cómo obtenerlos y dónde van, en `data/datasets/README.md`. Resumen:

| Conjunto | Para qué sirve | Formato | Notas |
| --- | --- | --- | --- |
| CSIC 2010 HTTP | Prueba principal: 36 000 peticiones normales de entrenamiento, 36 000 normales de prueba y 25 065 anómalas | Petición cruda (`--raw`) | Sintético y de una sola tienda en línea. Carpeta `data/datasets/csic2010/`; las etiquetas por tipo salen de `scripts/label-csic.py` |
| Log de Apache real (IEEE DataPort) | Tráfico real de otra aplicación: falsos positivos y tasa de lectura | Log combinado (después de convertirlo) | Sus etiquetas son de país o IP, **no de ataque** |
| `data/samples/` y `data/samples/eval/` | Muestras pequeñas y corpus sintético para pruebas y demo | Ambos | Versionados |

Las cadenas de ataque de los conjuntos son **texto inerte**: se leen y se analizan, nunca se ejecutan ni se envían a un servidor.

---

## 11. Pruebas, calidad y CI

| Qué | Cómo |
| --- | --- |
| Pruebas | `./mvnw verify`: 64 pruebas (57 unitarias y 7 de integración) |
| Una clase | `./mvnw test -Dtest=RulesLexerTest` |
| Cobertura | JaCoCo; reporte en `target/site/jacoco/index.html`. La compilación **falla** si la cobertura de líneas baja de 70 % en `lexer`, `parser` y `semantic` (los analizadores generados se excluyen) |
| Gramáticas | `./generar.sh` usa `cup -expect 0`: cualquier conflicto shift/reduce o reduce/reduce aborta |
| Código generado | `scripts/check-generated.sh` comprueba que coincide con `spec/` |
| CI | GitHub Actions (`.github/workflows/ci.yml`): `./mvnw verify` con JDK 17 y 21 en cada push a `main` y en cada pull request |

Convenciones: commits en inglés con *conventional commits* (`feat(lexer): ...`, `fix(sql): ...`), ramas `feature/...` y `fix/...`, y cambios a `main` por pull
request con la CI en verde. Las pruebas se nombran con su identificador (`UT-LEX-105`, `IT-006`...).

---

## 12. Límites y seguridad

**Límites de funcionamiento**

- Análisis **offline y por lotes**: `BLOCK` es un veredicto del reporte, no bloquea tráfico.
- Solo parámetros GET en logs de acceso (no guardan el cuerpo); GET y POST (`application/x-www-form-urlencoded`) en peticiones crudas. Sin JSON ni multipart.
- Subconjunto de SQL estilo MySQL; sin TLS ni IPv6; no se evalúan el destino ni el puerto destino de las reglas.
- Solo se reporta el primer error de sintaxis de un archivo de reglas.
- El valor `SUSPICIOUS` puede dar falsos positivos con texto normal que no parsea (por ejemplo nombres con apóstrofe).

**Límites de lo que se midió** (ver el informe): el 95,3 % de detección sobre CSIC 2010 es de **un mundo cerrado** (una sola tienda simulada, mismos generadores
en el entrenamiento y la prueba) y varios umbrales se fijaron después de ver ese conjunto. En un log real de otra aplicación, el perfil aprendido marcó el 9,1 %
del tráfico aun con plantillas de ruta. Exige tráfico de entrenamiento limpio y abundante.

**Seguridad**

- Las cargas de ataque son **datos inertes**: ningún código las ejecuta, las evalúa ni las envía. Revisado con `grep` de `ProcessBuilder`, `exec`, `ScriptEngine`,
  `HttpClient`, `Socket`, `openConnection` y `openStream` en `src/main` (0 resultados).
- Una aplicación vulnerable (por ejemplo DVWA) se usaría **solo en una máquina virtual aislada**, nunca en una red compartida.
- Los conjuntos de datos no se suben al repositorio.
- No hay datos personales en el repositorio.

---

## 13. Solución de problemas

| Síntoma | Causa probable | Qué hacer |
| --- | --- | --- |
| `Usage: waf-lite ...` y código 2 | Falta una opción o hay un argumento sin `--` | Revisar la [sección 4](#4-línea-de-comandos) |
| `archivo:línea:columna: syntax error ...` | Error de sintaxis en las reglas | Corregir esa línea; el mensaje dice qué token se encontró y cuáles se esperaban |
| `error: no normal requests could be read from ...` | `--learn` con el formato equivocado | Con `--log`, el archivo de aprendizaje debe ser un log; con `--raw` y `--eval`, peticiones crudas |
| La interfaz muestra "No hay servidor" | Se abrió `ui/index.html` como archivo | Usar `scripts/serve.sh` |
| `error: port 8787 is already in use` | Otro programa usa el puerto | `scripts/serve.sh 8788` |
| Los ejemplos de CSIC aparecen desactivados | Faltan los archivos de `data/datasets/csic2010/` | Seguir `data/datasets/README.md` |
| `./generar.sh` falla | No están `jflex` o `cup`, o la gramática tiene un conflicto | Instalarlos (Fedora: `dnf install jflex java_cup`) o resolver el conflicto |
| `generated code differs from spec/` | Se editó `spec/` sin regenerar | `./generar.sh` y volver a probar |
| `java -jar` no encuentra `lib/` | Se ejecutó desde otra carpeta | Ejecutar desde la carpeta del proyecto (el jar apunta a `../lib/`) |
| El jar de `dist/` tiene otra versión | Quedó un jar viejo | `scripts/package.sh` hace `clean` antes de empaquetar |

---

## 14. Glosario

| Término | Significado |
| --- | --- |
| **WAF** | *Web Application Firewall*: firewall de aplicaciones web |
| **Lexer** | Convierte texto en *tokens* (las piezas con significado: palabra clave, número, cadena) |
| **Parser** | Convierte tokens en un árbol según una gramática |
| **LALR** | Tipo de análisis sintáctico ascendente que genera JavaCUP |
| **AST** | Árbol de sintaxis abstracta de las reglas |
| **Estado léxico** | Modo de un lexer (por ejemplo "dentro de la fecha") que decide qué tokens se reconocen |
| **Token** | Unidad mínima de significado que produce un lexer |
| **SQLi** | Inyección SQL: la entrada del usuario cambia la estructura de una consulta |
| **XSS** | *Cross-site scripting*: se inyecta código que ejecuta el navegador |
| **CRLF** | Inyección de saltos de línea (`%0d%0a`) para falsificar cabeceras o respuestas |
| **SSI** | *Server-side includes*: directivas que ejecuta el servidor (`<!--#exec ...-->`) |
| **Carga (payload)** | El texto de ataque que se envía |
| **Ofuscación** | Esconder una carga con comentarios, mayúsculas o codificación para evadir un WAF |
| **Doble codificación** | Codificar dos veces (`%2527` para `'`); un WAF que decodifica una sola vez ve texto inofensivo |
| **Tautología** | Condición siempre verdadera (`OR 1=1`) |
| **Perfil aprendido** | Lo que el sistema aprende del tráfico normal: rutas, métodos, parámetros y caracteres |
| **TPR** | Tasa de detección: ataques detectados sobre ataques totales |
| **FPR** | Tasa de falsos positivos: peticiones normales marcadas sobre normales totales |
| **Baseline** | Detector de comparación (lista negra, libinjection, ModSecurity) |
| **CRS** | *OWASP Core Rule Set*: reglas genéricas de ModSecurity |
| **Paranoia (CRS)** | Nivel de 1 a 4 de agresividad de CRS: más alto detecta más y da más falsos positivos |
| **CSIC 2010** | Conjunto público de peticiones HTTP normales y anómalas de una tienda simulada |
| **Evento** | Una petición ya leída y decodificada, lista para el motor (`HttpEvent`) |
| **Veredicto** | `LOG`, `ALERT` o `BLOCK`, según la suma de puntajes |
