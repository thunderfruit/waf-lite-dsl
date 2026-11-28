# Muestras

Archivos pequeños escritos a mano para pruebas unitarias e integración.

| Archivo | Contenido | Pruebas |
| --- | --- | --- |
| `sample.rules` | 6 reglas de ejemplo (la última usa la verificación SQL) | UT-PAR-003, IT-001 a IT-005 |
| `access-benign.log` | 6 líneas normales (formato combinado) | IT-001 |
| `access-attacks.log` | 6 líneas con ataques y 1 línea mal formada | IT-002, IT-004, UT-LEX-102 |
| `requests-raw.txt` | 3 peticiones HTTP crudas (formato CSIC 2010): 1 GET y 1 POST normales, 1 POST con SQLi | UT-LEX-201 a UT-LEX-203, IT-005 |

**Seguridad:** las cadenas de ataque son solo texto de prueba. Nunca se ejecutan ni se envían a un servidor.
Las IPs son privadas (192.168.56.0/24 y 10.0.0.0/8) y no corresponden a equipos reales.

Etiquetas esperadas de `access-attacks.log` (línea: tipo): 1 SQLi (UNION), 2 SQLi (tautología),
3 SQLi ofuscada (comentarios y mayúsculas, E4), 4 XSS, 5 path traversal, 6 SQLi (consultas apiladas), 7 mal formada.

Etiquetas esperadas de `requests-raw.txt` (petición: tipo): 1 normal, 2 normal, 3 SQLi (tautología en el cuerpo POST).
