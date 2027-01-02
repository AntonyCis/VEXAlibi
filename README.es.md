# VEXAlibi

[English](README.md) | **Español**

[![CI](https://github.com/AntonyCis/VEXAlibi/actions/workflows/ci.yml/badge.svg)](https://github.com/AntonyCis/VEXAlibi/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

> CLI de auditoría de declaraciones VEX `not_affected` de Red Hat y Ubuntu a partir de reportes JSON de Trivy.

**VEXAlibi** es una CLI en Python que audita las declaraciones VEX `not_affected`
de los catálogos oficiales de **Red Hat** (CSAF VEX 2.0/2.1) y **Ubuntu**
(OpenVEX) a partir de un reporte JSON de [Trivy](https://trivy.dev), y señala
las que conviene revisar.

No sustituye a Trivy ni a los proveedores: VEXAlibi no decide si un CVE te
afecta. Su objetivo es acotar la revisión humana de declaraciones que (a) no
explican por qué el producto no está afectado, (b) contradicen lo que otro
proveedor publica para el mismo CVE y paquete fuente, (c) están corroboradas
por ambos proveedores o (d) fueron retiradas.

> **v0.3**: emite los cuatro veredictos `sin_razon`, `disputada`, `respaldada`
> y `retirada`, incluidas las retiradas de Red Hat registradas en
> `deletions.csv` o señaladas por el perfil `csaf_withdrawn` de CSAF 2.1. El
> reporte JSON usa `schema_version: "vexalibi.report.v0.3"`.
>
> Los mensajes de la CLI, los avisos y los nombres de los veredictos están
> actualmente en español. Se citan literalmente en este documento para que
> puedas reconocerlos en la salida.

## Requisitos

- Python 3.12 o superior (desarrollado y probado con 3.13).
- Dependencias: `typer`, `pydantic`, `httpx`, `packageurl-python`, `rich`.
- Solo para desarrollo: `pytest`.

## Instalación

Desde la raíz del repositorio:

```bash
python -m pip install -e .
# Si el backend de build no está disponible aislado:
python -m pip install -e . --no-build-isolation --no-deps
```

Para desarrollo:

```bash
python -m pip install -e ".[dev]"
python -m pytest
```

Sin instalar, también se puede ejecutar con `PYTHONPATH=src python -m vexalibi`.

## Uso

```bash
vexalibi --version
vexalibi audit reporte-trivy.json
vexalibi audit reporte-trivy.json --format json
vexalibi audit reporte-trivy.json -f json -o reporte-vexalibi.json
vexalibi audit reporte-trivy.json --offline --cache ./cache.sqlite3
vexalibi audit reporte-trivy.json --refresh
vexalibi audit --help
```

### Opciones de `audit`

| Opción | Descripción |
| --- | --- |
| `REPORT` | Ruta del reporte JSON de Trivy. Debe generarse con `trivy ... -f json`. Para auditar también los hallazgos ocultos por VEX, añade `--show-suppressed` al generar el reporte. |
| `-f`, `--format table\|json` | Formato de salida. Por defecto `table`. |
| `-o`, `--output PATH` | Escribe el reporte en un archivo UTF-8 (crea los directorios necesarios). El aviso de confirmación va a stderr. |
| `--cache PATH` | Ruta de la base SQLite de caché. Por defecto, la ubicación de caché del sistema (ver abajo). |
| `--offline` | Usa solo documentos ya presentes en la caché; no hace peticiones de red. |
| `--refresh` | Revalida contra los proveedores aunque la caché esté fresca. Excluyente con `--offline`. |

### Códigos de salida

| Código | Significado |
| --- | --- |
| `0` | Auditoría completada (aunque haya ítems para revisar o avisos). |
| `2` | Error de uso o de entrada: opciones excluyentes, reporte inexistente, JSON de Trivy inválido, error de E/S o de caché. |

### Caché

La caché es una base SQLite con una tabla `provider_documents` cuya clave es
`(provider, cve)`. Guarda el documento crudo y sus metadatos (`url`, `etag`,
`last_modified`, `fetched_at`, `http_status`, `content_type`, `content_sha256`,
`body`). **No se cachean veredictos**: cada ejecución vuelve a parsear y evaluar
los documentos, de modo que un cambio de reglas no queda oculto por la caché.

- Ruta por defecto: `%LOCALAPPDATA%\vexalibi\cache.sqlite3` en Windows;
  `$XDG_CACHE_HOME/vexalibi/cache.sqlite3` o `~/.cache/vexalibi/cache.sqlite3`
  en el resto. La variable de entorno `VEXALIBI_CACHE_DB` la sobrescribe.
- TTL de 24 h. Pasado ese tiempo se revalida con `If-None-Match` /
  `If-Modified-Since`: un `304` refresca la marca de tiempo sin descargar de
  nuevo; un `200` con contenido distinto reemplaza el documento. Durante ese
  reemplazo se parsea la copia previa en caché y se compara con la nueva para
  detectar declaraciones `not_affected` retiradas.
- Un `404` **no se cachea** (el documento puede publicarse más tarde). Un
  documento descargado que no pasa la validación de formato tampoco se cachea.
  Si existía una copia válida `200` en caché y el proveedor ahora responde
  `404`, las declaraciones antiguas se evalúan como `retirada` en esa ejecución
  y la entrada de caché se invalida para no seguir sirviendo el documento
  retirado. En Red Hat, ese mismo `404` con copia en caché consulta además el
  archivo oficial
  `https://security.access.redhat.com/data/csaf/v2/vex/deletions.csv`; si la
  ruta del documento figura allí, la evidencia de retirada es `deleted` con la
  marca de tiempo de eliminación en vez de `http_404`. El listado se carga bajo
  demanda solo en ese caso, se reutiliza en memoria hasta 24 h dentro de la
  misma instancia del proveedor y nunca se guarda en SQLite. Si el listado falla
  o la ruta no figura, la evidencia vuelve a `http_404`.
- Un documento `csaf_withdrawn` (perfil Withdrawn de CSAF 2.1) es válido pero no
  se cachea. Si existía una copia válida `200` en caché, sus declaraciones
  `not_affected` antiguas se evalúan como `retirada` con evidencia `withdrawn`
  y el motivo de `document.notes`; la entrada de caché se invalida.
  `provider_status` informa `withdrawn`.
- Ante un error de red, HTTP (distinto de los casos 404/retirado anteriores) o
  un documento inválido, si hay una copia válida en caché se usa como respaldo
  y se emite un aviso. Sin copia en caché, la consulta de ese proveedor queda
  como `error` en `provider_status` y el aviso correspondiente, sin interrumpir
  la auditoría.
- `--offline` solo considera utilizables las entradas con `http_status == 200`.
  Si falta el documento, el estado es `not_found` con el mensaje
  «sin documento en caché (modo offline)». El modo offline aún puede detectar
  retiradas por sustitución dentro del mismo documento OpenVEX, pero no cambios
  entre versiones del documento, una nueva entrada `404`/`deleted` del listado
  ni un documento `csaf_withdrawn` descargado.

## Qué revisa VEXAlibi

### Flujo

1. Lee `Results[].Vulnerabilities[]` y también
   `Results[].ExperimentalModifiedFindings[]` con `Type == "vulnerability"`
   (hallazgos ocultos por VEX cuando Trivy se ejecutó con `--show-suppressed`).
   Los hallazgos se normalizan a `ObservedFinding` y se deduplican por CVE y
   componente (mismo PURL canónico, o misma combinación de paquete y tipo
   cuando no hay PURL utilizable).
2. Para cada CVE distinto consulta el documento VEX oficial de cada proveedor
   (caché o HTTP) y lo parsea a declaraciones normalizadas `VexClaim` (una por
   producto).
3. Selecciona únicamente las declaraciones `not_affected` que cubren
   directamente un componente del reporte, incluidas las declaraciones de una
   copia previa en caché que ahora están retiradas.
4. Ejecuta `sin_razon`, `disputada`, `respaldada` y `retirada`. `retirada` es
   excluyente: una declaración retirada no se evalúa con las demás reglas. Los
   statements OpenVEX sustituidos dentro del mismo documento se ignoran en las
   comparaciones entre proveedores.
5. Construye un `ReviewFinding` por cada par (declaración, veredicto) e
   informa avisos de cobertura y comparación.
6. Emite una tabla legible o un JSON (`schema_version: "vexalibi.report.v0.3"`).

Los avisos no son veredictos. Por ejemplo, «Cobertura: ninguna declaración
`not_affected` cubre los hallazgos de …» indica que no hay nada que auditar
para ese CVE, no que el CVE sea seguro.

### Regla `sin_razon`

Se emite cuando una declaración `not_affected` que cubre el componente **no
aporta ninguna razón utilizable**. Hay razón utilizable si existe:

- una justificación VEX reconocida aplicable al producto:
  `component_not_present`, `vulnerable_code_not_present`,
  `vulnerable_code_not_in_execute_path`,
  `vulnerable_code_cannot_be_controlled_by_adversary` o
  `inline_mitigations_already_exist`; o
- un `impact_statement` (OpenVEX) o `threats[]` de categoría `impact` (CSAF)
  no vacío que no sea únicamente una palabra de severidad aislada
  (`Moderate`, `High`, etc.). Frases como `Moderate severity` sí cuentan como
  texto, pero una etiqueta estructurada siempre es preferible.

`status_notes` y las notas del CVE no sustituyen a la justificación ni al
impacto. Una etiqueta estructurada como `vulnerable_code_not_present` cuenta
aunque sea genérica.

En el JSON de salida, los ítems `sin_razon` incluyen la evidencia de los campos
ausentes (`FIELD_ABSENT`) y, si los hay, de los textos de impacto presentes que
se descartaron por ser solo severidad (`FIELD_PRESENT`).

### Regla `disputada`

Se emite cuando otro proveedor contradice la declaración `not_affected` para el
mismo CVE y paquete fuente:

- Se compara en `(CVE, nombre de paquete fuente normalizado)`. **No** se
  comparan versiones, releases ni arquitecturas.
- El agregado del otro proveedor debe ser `vulnerable`: al menos una
  declaración `affected` o `fixed`, y ninguna `not_affected` ni
  `under_investigation` para esa clave. `no_afectado`, `mixto`,
  `en_investigacion` y `sin_declaracion` no producen `disputada`.
- Se excluye la declaración objetivo si su única justificación es
  `component_not_present` (que un componente no esté incluido no contradice
  que otro proveedor lo tenga en su producto).
- Sin una clave de paquete fuente común no hay `disputada`; se emite el aviso
  «Comparación no concluyente…».

La regla es deliberadamente conservadora: una divergencia no implica
necesariamente un error, porque pueden diferir versiones o parches entre
distribuciones. El ítem incluye las declaraciones contrarias en
`counter_claims` y evidencia `COMPARISON` y `FIELD_PRESENT`.

Si una misma declaración cumple ambas reglas, aparecen **dos** ítems con el
mismo `claim_id` (uno por veredicto), cada uno con su propia evidencia.

### Regla `respaldada`

Se emite para una declaración `not_affected` que cubre un hallazgo cuando se
cumplen **todas** estas condiciones:

- tiene una razón utilizable (la misma comprobación que `sin_razon`: una
  justificación reconocida o una explicación de impacto utilizable);
- no está retirada;
- existe al menos una comparación con otro proveedor para la clave de paquete
  fuente compartida; y
- **todas** las comparaciones existentes para claves fuente compartidas tienen
  agregado `no_afectado` (ninguna `vulnerable`, `mixto`, `en_investigacion` ni
  `sin_declaracion`).

Por tanto, `respaldada` es un veredicto positivo: la declaración se explica por
sí misma y el otro proveedor también clasifica el mismo CVE y paquete fuente
como no afectado. No se emite solo por «no tener problemas»: si el otro
proveedor no tiene documento, no comparte clave fuente o está en
`under_investigation`/`mixto`, no hay `respaldada` (y sigue aplicando el aviso
de comparación no concluyente cuando no hay clave común). Es excluyente con
`sin_razon` y `disputada` para la misma declaración.

En el JSON de salida, los ítems `respaldada` incluyen evidencia `FIELD_PRESENT`
de la justificación/impacto propio, evidencia `COMPARISON` con valor
`no_afectado` y las declaraciones que corroboran en `supporting_claims`.

### Regla `retirada`

Se emite cuando una declaración `not_affected` que cubría un hallazgo ya no está
vigente en el catálogo oficial del proveedor. Se detecta de cuatro formas:

1. **Sustitución dentro del mismo documento OpenVEX**: un statement posterior
   para el mismo CVE y producto (ordenado por timestamp efectivo, con el
   posterior en `statements[]` ganando empates) tiene un estado distinto de
   `not_affected` (`affected`, `fixed` o `under_investigation`). El statement
   actual sustituye al anterior. Funciona también en modo offline.
2. **Revisión del documento (diff con caché)**: existía una copia válida `200`
   en caché y la nueva descarga tiene contenido distinto. Para cada declaración
   `not_affected` de la copia anterior que cubre un hallazgo del reporte, la
   identidad del producto se compara por PURL canónico (o `product_id` si no
   hay PURL): si el producto sigue en `not_affected` no se emite nada; si
   aparece con otro estado, `retirada` lleva ese nuevo estado y su `claim_id`;
   si el producto ya no aparece, `retirada` lleva `absent`.
3. **Documento no publicado (`404` tras una copia `200` en caché)**: cada
   declaración `not_affected` anterior que cubre un hallazgo pasa a `retirada`
   con evidencia `http_404`, o con `deleted` más la marca de tiempo de
   eliminación cuando `deletions.csv` de Red Hat confirma la retirada. Después
   se elimina la entrada de caché.
4. **Withdrawn de CSAF 2.1 (`csaf_withdrawn` tras una copia `200` en caché)**:
   Red Hat (o cualquier proveedor CSAF 2.1 servido por el parser) puede
   responder `200` con un documento del perfil Withdrawn (sin `product_tree` ni
   `vulnerabilities`, con una nota `Reasoning for Withdrawal` y al menos dos
   entradas en el historial de revisiones). Sus declaraciones anteriores pasan a
   `retirada` con evidencia `withdrawn` y el motivo del retiro. El documento
   retirado no se cachea y la entrada de caché se elimina.

`retirada` es excluyente y tiene prioridad sobre las demás reglas para esa
declaración. La declaración del ítem es la **antigua** `not_affected` (su
`claim_id`, versión y URL). Cada ítem incluye también evidencia `RETIREMENT`
cuyo `value` es `fixed`, `affected`, `under_investigation`, `absent`,
`http_404`, `deleted` o `withdrawn`; `claim_id` apunta al statement sustituto
cuando existe y `other_claim_ids` lista la declaración retirada. Para
`withdrawn`, `field_path` es `/document/category`; `deleted` y `withdrawn`
incluyen su detalle (marca de tiempo o motivo) en el mensaje de evidencia. Si
hay ítems `retirada` que cubren los hallazgos de un CVE, no se añade el aviso de
cobertura de ese CVE.

La detección de retiradas entre versiones del documento depende de tener una
copia válida previa en caché y de salir a la red (vencimiento del TTL o
`--refresh`). Una instalación nueva o un `404` sin copia previa en caché no
pueden distinguir un documento nunca publicado de uno retirado. `deletions.csv`
de Red Hat es una confirmación de mejor esfuerzo para un `404` con copia en
caché; `csaf_superseded` no se trata como retiro.

### Emparejamiento directo con el hallazgo

- La declaración cubre el componente comparando PURLs: tipo, namespace,
  nombre, versión y los cualificadores relevantes (`arch`, `distro`, `epoch`).
  Un cualificador ausente en la declaración funciona como comodín; si está
  presente, el hallazgo debe coincidir.
- Un PURL de declaración sin versión no cubre hallazgos (no se asume versión).
- Para paquetes `deb` de Ubuntu, `distro` se normaliza entre versión y nombre
  en clave: `ubuntu-22.04`, `22.04` y `jammy` son equivalentes. Trivy suele
  emitir `distro=ubuntu-22.04` y los VEX de Ubuntu usan `jammy`.
- Ubuntu toma los PURLs de `products[]` (`@id` o `identifiers.purl`).
- Red Hat resuelve los PURLs de componentes desde `product_tree`
  (`branches` y `relationships`); los PURLs de plataforma y los CPE se
  conservan como evidencia, pero no cubren paquetes.
- Si un hallazgo no tiene PURL o es inválido, se avisa y no se emite
  veredicto para él.

### Emparejamiento entre proveedores

Los nombres de paquete fuente se normalizan a minúsculas. Existe una tabla
explícita `SOURCE_ALIASES` en `src/vexalibi/matching.py`, **vacía en v0.3 a
propósito**: no se asumen equivalencias no verificadas ni se hace coincidencia
difusa. Por ejemplo, `openssh` ↔ `openssh` es comparable; `httpd` ↔ `apache2`
no lo es y produce un aviso de comparación no concluyente. Añadir un alias
exige una prueba que lo respalde.

### Avisos de cobertura

`service.py` añade avisos cuando:

- un CVE tiene hallazgos pero ninguna declaración `not_affected` los cubre
  (`Cobertura: ninguna declaración not_affected cubre los hallazgos de …`). El
  aviso se omite si ya hay ítems `retirada` que cubren los hallazgos de ese CVE;
- una declaración objetivo no tiene clave fuente común con las declaraciones
  del otro proveedor para ese CVE (`Comparación no concluyente para …`). Si el
  otro proveedor no tiene documento o no publica declaraciones para ese CVE,
  simplemente no hay contraste y no se añade este aviso. Las declaraciones
  retiradas no se comparan.

Los avisos se deduplican preservando el orden.

## Proveedores y formatos

| Proveedor | Formato | URL oficial |
| --- | --- | --- |
| Red Hat | CSAF VEX 2.0 (`csaf_vex`) / CSAF 2.1 (`csaf_withdrawn`) | `https://security.access.redhat.com/data/csaf/v2/vex/{YYYY}/cve-{YYYY}-{NNNN}.json` |
| Red Hat | Listado de documentos eliminados | `https://security.access.redhat.com/data/csaf/v2/vex/deletions.csv` |
| Ubuntu | OpenVEX | `https://raw.githubusercontent.com/canonical/ubuntu-security-notices/main/vex/cve/{YYYY}/{CVE-YYYY-NNNN}.json` |

Solo se usan campos documentados oficialmente por Trivy, CSAF y OpenVEX; los
detalles de cada mapeo están en `src/vexalibi/providers/redhat.py` y
`src/vexalibi/providers/ubuntu.py`.

- **CSAF (Red Hat)**: `document.category` puede ser `csaf_vex` o
  `csaf_withdrawn`. Para `csaf_vex`: `product_status.known_not_affected`,
  `known_affected`, `fixed` y `under_investigation`; `flags[].label` como
  justificación (solo para sus `product_ids`); `threats[]` con
  `category == "impact"` como explicación (solo para sus `product_ids`);
  `notes[]` como contexto. Las etiquetas de `flags` desconocidas se ignoran con
  aviso. Los productos se resuelven por `product_tree.branches` y
  `relationships` (con protección ante ciclos). Para `csaf_withdrawn`, el parser
  exige el perfil Withdrawn de CSAF 2.1: sin `product_tree` ni
  `vulnerabilities`, con `tracking.id`, al menos dos entradas en
  `tracking.revision_history` y exactamente una nota `description` con título
  `Reasoning for Withdrawal` en inglés/idioma no especificado (título traducido
  no vacío en otros idiomas). No produce declaraciones y conserva el texto de la
  nota como motivo del retiro. `deletions.csv` tiene el formato documentado de
  dos columnas (ruta relativa del VEX y timestamp RFC 3339) y solo se lee como
  confirmación de mejor esfuerzo tras un `404` de Red Hat con copia en caché.
- **OpenVEX (Ubuntu)**: `@context` debe declarar `openvex.dev/ns`; cada
  `statements[]` aporta `status`, `justification`, `impact_statement` y
  `status_notes`; los productos salen de `products[].@id` e
  `identifiers.purl`; el CVE de `vulnerability.name`. Un statement sin
  productos se omite con aviso. El nombre de paquete fuente se infiere del PURL
  `arch=source` del mismo statement cuando es inequívoco (misma versión y
  release normalizada). Los statements se ordenan por timestamp efectivo
  (timestamp del statement o del documento), con la posición posterior en
  `statements[]` ganando empates; un statement posterior reemplaza a uno
  anterior para el mismo producto. Cada producto CSAF tiene un único estado, así
  que los retiros de Red Hat se observan mediante documentos revisados, un `404`
  confirmado por `deletions.csv` o un documento `csaf_withdrawn`.

No se confía en el campo aplanado `Statement` / `Source` de Trivy: Trivy
guarda solo el último estado VEX por hallazgo, en OpenVEX `Statement` es el
`justification` (perdiendo `impact_statement` y `status_notes`) y en CSAF es el
primer `threat` de impacto (en Red Hat suele ser solo `"Moderate"`), y `Source`
no es un identificador canónico de proveedor. Por eso VEXAlibi consulta los
catálogos oficiales.

## Arquitectura

```text
src/vexalibi/
├── cli.py               # CLI Typer (audit, --version)
├── service.py           # Orquestación: entrada → documentos → reglas → reporte
├── cache.py             # Caché SQLite (provider_documents)
├── matching.py          # PURLs, cobertura, normalización de distro, claves fuente
├── models/
│   ├── trivy.py         # Modelos del reporte de Trivy
│   ├── findings.py      # Component, ObservedFinding
│   ├── vex.py           # ProviderDocument, VexClaim, ClaimProduct, SourceRef, enums
│   └── audit.py         # AuditContext/Report, Evidence, ReviewFinding, salida
├── inputs/trivy.py      # Adaptador de entrada Trivy
├── providers/
│   ├── base.py          # Interfaz VexProvider, descarga, caché, fallback
│   ├── redhat.py        # Parser CSAF VEX 2.0/2.1 y consulta de deletions.csv
│   └── ubuntu.py        # Parser OpenVEX
├── rules/
│   ├── base.py          # Rule, RuleHit, AuditContext, ComparisonAssessment, RetirementAssessment
│   ├── sin_razon.py     # Regla sin_razon
│   ├── disputada.py     # Regla disputada
│   ├── respaldada.py    # Regla respaldada
│   ├── retirada.py      # Regla retirada y ayudas de comparación de versiones
│   └── registry.py      # Reglas activas en v0.3
└── reports/
    ├── json_report.py   # Serialización JSON del AuditReport
    └── table.py         # Tabla Rich (marco ASCII, salida cp1252-segura)
```

Cada capa es extensible sin tocar las demás: un proveedor nuevo implementa
`VexProvider` y produce `VexClaim`; una regla nueva implementa `Rule` y se
registra en `rules/registry.py`; un formato de salida nuevo consume
`AuditReport`.

### Modelo de salida

`AuditReport` contiene `schema_version`, `tool_version`, `generated_at`,
`input` (`path`, `sha256`, `artifact_name`, `artifact_type`), `summary`
(`findings`, `unique_cves`, `claims_evaluated`, `review_items`, `sin_razon`,
`disputada`, `respaldada`, `retirada`), `items` (`ReviewFinding[]`),
`provider_status` (`provider`, `cve`, `status`, `document_url`, `message`,
`claims`) y `warnings`.

`ReviewFinding` incluye `declaration`, `evidence`, `counter_claims` (para
`disputada`) y `supporting_claims` (para `respaldada`). `EvidenceKind` incluye
`RETIREMENT` (añadido en v0.2). `provider_status[].status` es `ok`, `not_found`,
`withdrawn` o `error`.

`claims_evaluated` cuenta las declaraciones `not_affected` que cubren algún
hallazgo y fueron evaluadas, incluidas las declaraciones de una copia previa en
caché que produjeron un veredicto `retirada`. `review_items` cuenta los ítems
que requieren revisión: `sin_razon + disputada + retirada`; `respaldada` es
positivo y no suma a `review_items`. Una declaración puede generar dos ítems de
revisión (`sin_razon` y `disputada`).

## Limitaciones conocidas (v0.3)

- Solo Red Hat y Ubuntu; solo reportes JSON de Trivy.
- Sin alias de paquetes fuente entre distribuciones (`SOURCE_ALIASES` vacía).
- Sin coincidencia difusa de paquetes ni de versiones.
- Solo se auditan declaraciones `not_affected` que cubren directamente un
  componente del reporte mediante PURL; sin PURL no hay veredicto.
- `respaldada` exige el respaldo de una declaración `not_affected` de otro
  proveedor para la misma clave de paquete fuente; con un solo proveedor nunca
  se emite.
- La detección de `retirada` entre versiones del documento exige una copia
  válida `200` previa en caché y una revalidación de red (vencimiento del TTL o
  `--refresh`). Una instalación nueva o el modo offline solo pueden detectar la
  sustitución dentro del mismo documento OpenVEX. Un `404` sin copia previa en
  caché se reporta como `not_found`, no como `retirada`.
- `deletions.csv` de Red Hat solo se consulta bajo demanda ante un `404` con
  copia válida previa en caché. El listado es grande (~15 MB), no se persiste en
  SQLite y no se puede consultar en modo offline; si no está disponible o no
  contiene la ruta, la evidencia de retirada vuelve a `http_404`. Un documento
  `csaf_withdrawn` solo produce `retirada` si se descarga al revalidar y existe
  una copia válida previa; `csaf_superseded` no se trata como retiro.
- Un reporte de Trivy filtrado con VEX y sin `--show-suppressed` no incluye los
  hallazgos ocultos, por lo que no pueden auditarse.
- La inferencia de paquete fuente en OpenVEX depende de que el statement
  incluya el PURL `arch=source`; si es ambiguo, no se infiere.

## Pruebas

```bash
python -m pytest
```

Las pruebas no usan red: los documentos y listados se sirven con
`httpx.MockTransport` o desde una caché SQLite precargada con fixtures
sintéticas de estructura oficial. `tests/test_acceptance.py` cubre los diez
casos aprobados:

1. `not_affected` sin justificación ni explicación → `sin_razon`.
2. `not_affected` de Ubuntu con justificación e impacto frente a `fixed` de
   Red Hat para el mismo paquete fuente → `disputada`.
3. CVE sin declaración `not_affected` que cubra el paquete → sin veredicto,
   con aviso de cobertura.
4. Declaraciones con razón utilizable corroboradas por ambos proveedores → dos
   ítems `respaldada`, cero ítems de revisión.
5. `httpd` (Red Hat) frente a `apache2` (Ubuntu), sin alias → sin ítems, con
   aviso de comparación no concluyente.
6. Documento OpenVEX donde un statement posterior cambia `not_affected` por
   `fixed` para el mismo producto → `retirada`.
7. Documento en caché actualizado de `not_affected` a `fixed` en una nueva
   revisión → `retirada` con la declaración antigua y el estado nuevo como
   evidencia.
8. Documento en caché que ahora responde HTTP `404` → `retirada` con evidencia
   `http_404`, entrada de caché invalidada y sin aviso de cobertura.
9. Documento de Red Hat en caché que ahora responde HTTP `404` y figura en
   `deletions.csv` → `retirada` con evidencia `deleted` y marca de tiempo de
   eliminación, entrada de caché invalidada y sin aviso de cobertura.
10. Documento de Red Hat en caché reemplazado por un `csaf_withdrawn` de CSAF
    2.1 → `retirada` con evidencia `withdrawn` y el motivo del retiro,
    `provider_status` `withdrawn`, entrada de caché invalidada.

## Comunidad y contribución

Las contribuciones son bienvenidas. Antes de abrir un issue o un pull request,
consulta:

- [`CONTRIBUTING.md`](CONTRIBUTING.md): entorno de desarrollo, arquitectura,
  guías para proveedores, reglas, emparejamiento, caché, pruebas y proceso de
  pull requests.
- [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md): código de conducta de la
  comunidad (Contributor Covenant 2.1).
- [`SECURITY.md`](SECURITY.md): cómo reportar vulnerabilidades de forma
  privada.
- [`CHANGELOG.md`](CHANGELOG.md): cambios notables del proyecto.

Las plantillas de issues y de pull requests están en `.github/`. La integración
continua (`.github/workflows/ci.yml`) ejecuta las pruebas en Python 3.12 y 3.13
sobre Linux y Windows, y Dependabot vigila las dependencias semanalmente.

## Licencia

MIT. Consulta `LICENSE`.
