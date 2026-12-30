# Laboratorio 1 — Bitácora de auditoría de la cadena de suministro

- **Autor/a:** Miguel Ángel García Ogando
- **Repositorio:** https://github.com/m18u31/reportaudit-lab
- **Sistema operativo y versión de Python usados:** Ubuntu 24.04.5 LTS (WSL2), Python 3.12.3

> Completa cada sección en el momento en que la guía te lo pide, no al final.
> Una bitácora escrita "de memoria" al terminar no sirve como evidencia.

---

## Parte C — Auditoría manual de ReportAudit

Las líneas de la segunda columna se refieren a app/reporte_auditoria.py.

| Función o constante | Línea | Sospecha | Origen (source) | Destino (sink) | Impacto para el negocio |
|---|---|---|---|---|---|
| buscar_reportes_cliente | 41–42 | El nombre se concatena con la consulta SQL. | Parámetro cliente de la URL (servicio.py, 41–42). | cursor.execute(query) | Un cliente legítimo puede quedarse sin informe. Una consulta alterada podría revelar importes de otras empresas. |
| convertir_a_pdf | 50–51 | El nombre del archivo se incorpora directamente a una orden del sistema. | Parámetro archivo de la URL (servicio.py, 53–55). | os.system(comando) | Una orden imprevista podría modificar o eliminar informes con los permisos del servicio. |
| cargar_configuracion | 29–33 | El cargador YAML permite construir objetos de Python. | Archivo local app/config.yaml (servicio.py, 22–23). | yaml.load(f, Loader=yaml.Loader) | Si alguien modificara el archivo, podría comprometer el servidor al arrancar el servicio. |
| hash_password_legacy | 55–57 | MD5 sin una sal individual. | Argumento password del sistema heredado. | hashlib.md5(password.encode()).hexdigest() | Una filtración de hashes facilitaría identificar contraseñas repetidas y comprometer cuentas de clientes. |
| NOTIFICATION_API_KEY y SMTP_PASSWORD | 21–22 y 62 | Dos credenciales escritas en el código. | Literales del módulo. | El repositorio expone ambas. notificar_cliente también imprime el prefijo de la clave. | Si fueran válidas, un tercero podría enviar notificaciones o correos en nombre de ReportAudit. |

Solo los dos primeros recorridos parten de parámetros HTTP. El servicio revisado no llama a la función de contraseñas ni utiliza la contraseña SMTP.

### C.2 — Prueba con un nombre legítimo

La base de ejemplo contiene dos informes de acme_corp y uno de o'brien_ltd por importe de 700. En una prueba directa de buscar_reportes_cliente con SQLite en Windows, el primer cliente devolvió los dos informes. Para el segundo, la línea 42 produjo el siguiente error.

`sqlite3.OperationalError: near "brien_ltd": syntax error`

El apóstrofo del apellido cierra antes de tiempo la cadena que delimita el nombre en la consulta de la línea 41. El resto se interpreta como parte de la instrucción SQL. Por eso la consulta falla aunque el cliente exista. La corrección con parámetros corresponde a la parte M.

**Comprobación en Ubuntu (WSL2), 29/12/2026.** Al abrir `http://127.0.0.1:8087/reportes?cliente=o%27brien_ltd`, el navegador mostró «Internal Server Error». La traza de Flask enlaza la llamada de `servicio.py` (línea 42) con `cursor.execute(query)` en `reporte_auditoria.py` (línea 42). SQLite produjo el mismo error de sintaxis y Flask registró el estado HTTP 500. Véanse las figuras 7 y 8 del documento de evidencias.

---

## Matriz de detección (se completa a lo largo del laboratorio)

Marca ✓ (lo detectó, anota la regla) o ✗ (no lo detectó) en cada columna cuando
llegues a la parte correspondiente.

| Hallazgo | Manual (C) | SonarQube for IDE sin conexión (D) | SonarQube for IDE en Connected Mode (E) | SonarQube Cloud (F) | CodeQL (F) | Semgrep (G) | Trivy (K) |
|---|---|---|---|---|---|---|---|
| H1 Inyección SQL en `buscar_reportes_cliente` | ✓ Concatenación en SQL, líneas 41–42. | ✗ | ✗ | ✓ SQL Injection via URL query parameter (L42) | ✓ py/sql-injection (L42) | ✗ | n/a |
| H2 Inyección de comandos en `convertir_a_pdf` | ✓ Orden del sistema construida con el nombre del archivo, líneas 50–51. | ✗ | ✗ | ✓ Command Injection via URL query parameter (L51) | ✓ Uncontrolled command line (L51) | ✗ | n/a |
| H3 Deserialización YAML insegura en `cargar_configuracion` | ✓ Cargador YAML inseguro, línea 33. | ✗ | ✗ | ✗ | ✗ | ✓ avoid-pyyaml-load | n/a |
| H4 Hash MD5 en `hash_password_legacy` | ✓ MD5 sin sal, línea 57. | ✓ python:S4790 (L57) | ✓ python:S4790 (L57) | ✓ python:S4790 (L57) | ✓ Use of a broken or weak cryptographic hashing algorithm on sensitive data (L57) | ✓ insecure-hash-algorithm-md5 y md5-used-as-password | n/a |
| H5 Clave de API escrita en el código | ✓ Clave de API en el código, línea 21. | ✗ | ✗ | ✗ | ✗ | ✗ | ✗ |
| H6 Contraseña SMTP escrita en el código | ✓ Contraseña SMTP en el código, línea 22. | ✓ python:S2068 (L22) | ✓ python:S2068 y secrets:S7552 (L22) | ✓ python:S2068 y secrets:S7552 (L22) | ✗ | ✗ | ✗ |

**G.8 — Comparación con la auditoría manual.** En H1, Show paths de CodeQL parte de la importación de `request` en `servicio.py` (línea 14). El dato externo se lee en la línea 41 con `request.args.get("cliente", "")` y pasa a `buscar_reportes_cliente` como `nombre_cliente`. En `reporte_auditoria.py` se concatena en la consulta (línea 41) y llega a `cursor.execute(query)` (línea 42). La entrada y el punto de ejecución coinciden con los identificados a mano.

Ambos motores detectaron H1, H2 y H4. Solo SonarQube Cloud detectó H6, con dos avisos para la misma contraseña. Ninguno señaló H3 ni H5. El aviso de CodeQL de la línea 62 se refiere al registro de información sensible, no a la definición de la clave de API. El aviso de SonarQube sobre CSRF en `servicio.py` queda fuera de los seis hallazgos.


**F.6 — Connected Mode.** El editor pasó de dos a tres avisos. La regla secrets:S7552 identifica la contraseña SMTP que python:S2068 ya señalaba en la línea 22 (H6). Se mantiene python:S4790 en la línea 57 (H4). En ambas ejecuciones se detectaron dos de los seis hallazgos manuales.

**Conclusión de la matriz.** Ninguna herramienta detectó los seis hallazgos. La revisión manual identificó la clave de API (H5) que ninguno de los analizadores señaló. Semgrep detectó la carga insegura de YAML (H3), mientras que SonarQube Cloud y CodeQL coincidieron en las dos inyecciones y el uso de MD5. CodeQL también advirtió del registro de información sensible (línea 62), que ya había anotado en C. SonarQube añadió un aviso sobre CSRF en servicio.py:25 que no figuraba en la revisión manual.

Trivy no señaló la clave de API ni la contraseña SMTP. Los patrones de secretos pueden omitir credenciales sin un formato reconocible. En cambio, SonarQube identificó la contraseña por el nombre de la variable. El análisis de dependencias de Trivy coincidió con Grype en los 13 avisos de Flask, Jinja2 y Werkzeug (1 alto, 11 medios y 1 bajo).

---

## Parte J — SBOM: el iceberg medido

| Dato | Valor |
|---|---|
| Dependencias directas (`requirements.in`) | 2 (Flask y PyYAML) |
| Componentes Python en el SBOM | 9 (2 directos y 7 transitivos) |
| Otros componentes que aparezcan en el SBOM (si los hay) y de dónde salen | 4 acciones de .github/workflows/cadena-suministro.yml (checkout, SonarQube Scan y CodeQL init y analyze) |
| Formato y versión de especificación del SBOM (`bomFormat`, `specVersion`) | CycloneDX 1.7 |

---

## Parte J — Triage de vulnerabilidades de dependencias (Grype)

| Paquete | Versión | ¿Directa o transitiva? (usa `# via`) | CVE / GHSA | Severidad | Corregida en | ¿Explotable en ReportAudit? ¿Por qué? | Decisión |
|---|---|---|---|---|---|---|---|
| werkzeug | 3.0.1 | Transitiva (Flask) | CVE-2024-34069 / GHSA-2g68-c3qc-8985 | High | 3.0.3 | No en el arranque directo. El depurador está desactivado (servicio.py:64). | Actualizar con PR #20 y documentar en VEX |
| werkzeug | 3.0.1 | Transitiva (Flask) | CVE-2024-49767 / GHSA-q34m-jh98-gwm2 | Medium | 3.0.6 | No se observa uso de formularios ni de request.files. Las rutas GET leen request.args (servicio.py:41,53). | Actualizar con PR #20 |
| jinja2 | 3.1.2 | Transitiva (Flask) | CVE-2024-34064 / GHSA-h75v-3vvj-5mfj | Medium | 3.1.4 | Sin uso de xmlattr ni claves externas en plantillas. Se devuelve JSON (servicio.py:31,43,58). | Actualizar con PR #20 |
| jinja2 | 3.1.2 | Transitiva (Flask) | CVE-2024-22195 / GHSA-h5c8-rqwp-cp95 | Medium | 3.1.3 | Sin uso de xmlattr ni claves externas en plantillas. Se devuelve JSON (servicio.py:31,43,58). | Actualizar con PR #20 |
| werkzeug | 3.0.1 | Transitiva (Flask) | CVE-2024-49766 / GHSA-f9vj-2wh5-fj8j | Medium | 3.0.6 | No en Ubuntu con Python 3.12. El fallo requiere Windows y Python anterior a 3.11. | Actualizar con PR #20 |
| werkzeug | 3.0.1 | Transitiva (Flask) | CVE-2026-27199 / GHSA-29vq-49wr-vm6x | Medium | 3.1.6 | No en Ubuntu. El aviso de safe_join afecta a nombres de dispositivo de Windows. | Actualizar con PR #20 |
| werkzeug | 3.0.1 | Transitiva (Flask) | CVE-2025-66221 / GHSA-hgf8-39gv-g3f2 | Medium | 3.1.4 | No en Ubuntu. El aviso de safe_join afecta a nombres de dispositivo de Windows. | Actualizar con PR #20 |
| jinja2 | 3.1.2 | Transitiva (Flask) | CVE-2024-56326 / GHSA-q2x7-8rv6-6q7h | Medium | 3.1.5 | Las vistas devuelven JSON y no ejecutan format en una plantilla aislada (servicio.py:31,43,58). | Actualizar con PR #20 |
| werkzeug | 3.0.1 | Transitiva (Flask) | CVE-2026-21860 / GHSA-87hc-h4r5-73f7 | Medium | 3.1.5 | No en Ubuntu. El aviso de safe_join afecta a nombres de dispositivo de Windows. | Actualizar con PR #20 |
| jinja2 | 3.1.2 | Transitiva (Flask) | CVE-2025-27516 / GHSA-cpwx-vrp4-4pq7 | Medium | 3.1.6 | No se usa el filtro attr en plantillas aisladas. Las vistas usan jsonify (servicio.py:31,43,58). | Actualizar con PR #20 |
| werkzeug | 3.0.1 | Transitiva (Flask) | CVE-2026-102598 / GHSA-g6x2-hccm-hh4m | Medium | 3.1.9 | No en Ubuntu. El aviso de safe_join afecta a nombres de dispositivo de Windows. | Actualizar con PR #20 |
| jinja2 | 3.1.2 | Transitiva (Flask) | CVE-2024-56201 / GHSA-gmj6-6f8f-6699 | Medium | 3.1.5 | No se compilan plantillas con nombres externos. Las vistas devuelven JSON (servicio.py:31,43,58). | Actualizar con PR #20 |
| flask | 3.0.0 | Directa | CVE-2026-27205 / GHSA-68rp-wp8r-4726 | Low | 3.1.3 | No se observa acceso a session en las rutas JSON de servicio.py:28–58. | Actualizar con PR #20 |

**Comparación con Dependabot.** Coinciden los 13 identificadores GHSA de Flask, Jinja2 y Werkzeug. Grype clasifica un aviso como alto, once como medios y uno como bajo. Todos tienen una versión corregida disponible.

**Documento VEX.** [OpenVEX](evidencias/reportaudit.openvex.json). CVE-2024-34069 no afecta al arranque directo del laboratorio porque app/servicio.py:64 desactiva el depurador con debug=False.

---

## Parte L y M — Antes y después

| Medida | Antes | Después |
|---|---|---|
| Hallazgos de Semgrep en `app/` | 3 | 0 |
| Alertas abiertas de CodeQL (Security → Code scanning) | 4 | 0 |
| Vulnerabilidades en SonarQube Cloud (rama main) | 6 avisos de seguridad | 1 aviso CSRF (S4502, former-hotspot) |
| Security Hotspots por revisar en SonarQube Cloud | Sin recuento inicial verificado | 0 |
| Vulnerabilidades de Grype sobre el SBOM | 13 | 0 |
| Alertas abiertas de Dependabot | 13 | 0 |

---

## Preguntas de comprobación (Sección 7 de la guía)

1. Windows aloja la interfaz de VS Code y el navegador. En Ubuntu (WSL2) están mi copia de Git, el entorno virtual, Flask y las herramientas locales. Así puedo usar las utilidades Linux de la guía en un entorno parecido al de los ejecutores de Actions. GitHub guarda el repositorio remoto, las revisiones y los resultados del pipeline.
2. Flask 3.0.0 era una dependencia directa porque figuraba en requirements.in. Werkzeug 3.0.1 aparecía en el SBOM y en requirements.txt con la indicación «via flask». Era transitiva porque Flask la necesitaba.
3. El source es el punto donde entra el dato y el sink es la operación que lo utiliza. En servicio.py:41 se leía cliente desde la URL. El valor pasaba a buscar_reportes_cliente y terminaba en cursor.execute en reporte_auditoria.py:42.
4. El apóstrofo de o'brien_ltd cerraba la cadena SQL antes de tiempo. El error y la concatenación mostraban que un dato podía modificar la sintaxis de la consulta. Con parámetros, SQLite recibe el nombre por separado y devuelve el único informe de ese cliente.
5. Semgrep bloqueó el commit en mi equipo antes de que llegara a GitHub. Sus reglas detectaron el cargador YAML y dos usos inseguros de MD5 en una misma línea, pero omitieron las inyecciones. Además, el hook depende de la instalación local. Los análisis obligatorios de la PR cubren esas limitaciones.
6. Las herramientas aplican reglas distintas. CodeQL y SonarQube Cloud siguieron los datos de la petición hasta las operaciones de H1 y H2. Solo Semgrep señaló H3. Trivy identificó los 13 avisos de dependencias y omitió ambos secretos. Ninguna herramienta cubrió toda la matriz.
7. La PR #21 cambió el código que analizaba CodeQL y dejó intactas las versiones vulnerables. La PR #20 actualizó los manifiestos que lee Dependabot. Por eso cada grupo de alertas se cerró al cambiar aquello que analizaba su herramienta.
8. Borrar el literal deja copias en commits anteriores. Si la credencial es válida, hay que revocarla, emitir otra, almacenarla fuera del repositorio y revisar los registros de uso. Eliminarla del código por sí solo no invalida las copias.
9. El VEX deja una decisión verificable sobre una versión y un contexto. Para CVE-2024-34069 documenté que el arranque directo de ReportAudit usa debug=False en servicio.py:64. El depurador afectado queda desactivado. Si cambia el arranque, hay que revisar la conclusión. Ignorar la alerta perdería esa justificación.
10. El instalador compara la suma SHA-256 calculada con la publicada para la descarga. Una diferencia permite rechazar el archivo. La coincidencia no garantiza que sea inocuo. Como ilustra el caso Trivy de 2026, si se compromete el proceso de publicación pueden distribuirse un binario alterado y su suma correspondiente.
11.
12.


## F.3 — SonarQube Cloud

- Organization Key: m18u31
- Project Key: m18u31_reportaudit-lab


## I.3 — Dependabot

Las 13 alertas corresponden a Flask (directa, via -r requirements.in), Jinja2 y Werkzeug (transitivas, via flask). La alerta #13 (CVE-2026-102598, severidad media) afecta a Werkzeug 3.0.1 en requirements.txt. La primera versión corregida es 3.1.9. La PR #20 incluye notas de versión y ejecuta el pipeline. Actualiza tanto requirements.in como requirements.txt y se fusionó en M.5.

## Backlog del laboratorio (Issues)

| Issue | Título | PR o evidencia de cierre |
|---|---|---|
| #1 | Adopt an international pull request template | PR #14 |
| #2 | Run SAST (SonarQube Cloud and CodeQL) on every pull request | PR #15 |
| #3 | Block insecure commits with a Semgrep pre-commit hook | PR #16 |
| #4 | Enable Dependabot alerts and security updates | PR #17 y alerta #13 de Dependabot (PR #20) |
| #5 | Remediate the findings of the security audit | [PR #21](https://github.com/m18u31/reportaudit-lab/pull/21) |
| #6 | Upgrade the vulnerable dependencies | [PR #20](https://github.com/m18u31/reportaudit-lab/pull/20) |
| #7 | Publish the audit log and the before/after evidence | |
| #8 | Detect ReportAudit credentials in the whole Git history | |
| #9 | Make SCA and secret scanning required checks on main | |
| #10 | Publish a security policy and a private vulnerability reporting channel | |
| #11 | Release v1.0.0 with an SBOM and signed provenance | |
| #12 | Measure supply-chain maturity with OpenSSF Scorecard | |
| #13 | Build the CRA evidence index | |
