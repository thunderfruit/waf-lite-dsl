# Datasets (no se versionan)

Esta carpeta está en `.gitignore`. El autor descarga los datasets aquí. No se suben al repositorio.

| Dataset | Uso | Cómo obtenerlo | Carpeta local |
| --- | --- | --- | --- |
| CSIC 2010 HTTP | Prueba principal de SQLi (E1, E2). Formato de petición HTTP cruda, se lee con `rawhttp.flex` | DOI 10.23721/100/1478804 (el portal pide registro y el sitio original del CSIC no respondía el 2026-11-02). Copia pública usada: gitlab.fing.edu.uy/gsi/web-application-attacks-datasets, carpeta `csic_2010` (3 archivos `.txt`; licencia por verificar) | `csic2010/` |
| CIC-IDS2017 | XSS y fuerza bruta (archivo del jueves, ataques web) | Página oficial del dataset CIC-IDS2017 de la Universidad de New Brunswick (Sharafaldin et al., 2018). Requiere formulario (por verificar) | `cicids2017/` |
| Loghub (Apache, Linux, OpenSSH) | Tasa de parseo y rendimiento (E3, ST-005). Sin etiquetas de ataque | Repositorio público de Loghub (Zhu et al., 2023, arXiv:2008.06448) | `loghub/` |
| BKD access log (IEEE DataPort, "Apache Web Server - Access Log Pre-processing for Web Intrusion Detection") | Tráfico real de otra aplicación: falsos positivos y tasa de parseo (E5). **Sus etiquetas no son de ataque** (país o IP), no usarlo como verdad de SQLi/XSS | Descargar el `.xlsx` de IEEE DataPort (pide login gratis) y convertirlo con `scripts/xlsx_to_access_log.py` (necesita `openpyxl`) | `bkd_access.log` |
| Logs propios (Could) | DVWA atacado con sqlmap, etiquetado a mano | Solo en una VM aislada (red host-only). Ver `docs/06-plan-de-pruebas.md` | `own/` |

Reglas:
1. Anotar en `docs/06-plan-de-pruebas.md` la fecha de descarga y el hash SHA-256 de cada archivo.
2. Se puede subir al repositorio una muestra pequeña (menos de 1 MB) en `data/samples/`, si la licencia lo permite.
3. Nunca ejecutar los payloads de los datasets. Son datos inertes.
