# Golden files

TDD: primero se escribe la entrada y la salida esperada, después la implementación.

- `lexer/<caso>.in` y `lexer/<caso>.tokens`: entrada y lista de tokens esperada (tipo, texto, línea, columna).
- `parser/<caso>.rules` y `parser/<caso>.ast`: entrada y AST esperado.
- `sql/<caso>.sql` y `sql/<caso>.expected`: consulta y resultado esperado (estructura o "sospechosa").

El nombre del caso empieza con el ID de la prueba, por ejemplo `UT-LEX-001-keywords.in`.
