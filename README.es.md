# VEXAlibi

[English](README.md) | **Español**

[![CI](https://github.com/AntonyCis/VEXAlibi/actions/workflows/ci.yml/badge.svg)](https://github.com/AntonyCis/VEXAlibi/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

> CLI de auditoría de declaraciones VEX `not_affected` de Red Hat y Ubuntu a partir de reportes JSON de Trivy.

**VEXAlibi** es una CLI en Python que audita las declaraciones VEX `not_affected`
de los catálogos oficiales de **Red Hat** (CSAF VEX 2.0) y **Ubuntu** (OpenVEX)
a partir de un reporte JSON de [Trivy](https://trivy.dev), y señala las que
conviene revisar.

No sustituye a Trivy ni a los proveedores: VEXAlibi no decide si un CVE te
afecta. Su objetivo es acotar la revisión humana de declaraciones que (a) no
explican por qué el producto no está afectado, o (b) contradicen lo que otro
proveedor publica para el mismo CVE y paquete fuente.

> **v0.1**: solo emite los veredictos `sin_razon` y `disputada`. Los valores
> `respaldada` y `retirada` existen en el enum `Verdict` como reserva para
> versiones futuras, pero no se emiten.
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
  nuevo; un `200` reemplaza el documento.
- Un `404` **no se cachea** (el documento puede publicarse más tarde). Un
  documento descargado que no pasa la validación de formato tampoco se cachea.
- Ante un error de red, HTTP (distinto de 404) o un documento inválido, si hay
  una copia válida en caché se usa como respaldo y se emite un aviso. Sin copia
  en caché, la consulta de ese proveedor queda como `error` en `provider_status`
  y el aviso correspondiente, sin interrumpir la auditoría.
- `--offline` solo considera utilizables las entradas con `http_status == 200`.
  Si falta el documento, el estado es `not_found` con el mensaje
  «sin documento en caché (modo offline)».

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
   directamente un componente del reporte.
4. Ejecuta las reglas `sin_razon` y `disputada` sobre cada declaración
   seleccionada.
5. Construye un `ReviewFinding` por cada par (declaración, veredicto) e
   informa avisos de cobertura y comparación.
6. Emite una tabla legible o un JSON (`schema_version: "vexalibi.report.v0.1"`).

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
explícita `SOURCE_ALIASES` en `src/vexalibi/matching.py`, **vacía en v0.1 a
propósito**: no se asumen equivalencias no verificadas ni se hace coincidencia
difusa. Por ejemplo, `openssh` ↔ `openssh` es comparable; `httpd` ↔ `apache2`
no lo es y produce un aviso de comparación no concluyente. Añadir un alias
exige una prueba que lo respalde.

### Avisos de cobertura

`service.py` añade avisos cuando:

- un CVE tiene hallazgos pero ninguna declaración `not_affected` los cubre
  (`Cobertura: ninguna declaración not_affected cubre los hallazgos de …`);
- una declaración objetivo no tiene clave fuente común con las declaraciones
  del otro proveedor para ese CVE (`Comparación no concluyente para …`). Si el
  otro proveedor no tiene documento o no publica declaraciones para ese CVE,
  simplemente no hay contraste y no se añade este aviso.

Los avisos se deduplican preservando el orden.

## Proveedores y formatos

| Proveedor | Formato | URL oficial |
| --- | --- | --- |
| Red Hat | CSAF VEX 2.0 (`csaf_vex`) | `https://security.access.redhat.com/data/csaf/v2/vex/{YYYY}/cve-{YYYY}-{NNNN}.json` |
| Ubuntu | OpenVEX | `https://raw.githubusercontent.com/canonical/ubuntu-security-notices/main/vex/cve/{YYYY}/{CVE-YYYY-NNNN}.json` |

Solo se usan campos documentados oficialmente por Trivy, CSAF y OpenVEX; los
detalles de cada mapeo están en `src/vexalibi/providers/redhat.py` y
`src/vexalibi/providers/ubuntu.py`.

- **CSAF (Red Hat)**: `document.category` debe ser `csaf_vex`;
  `product_status.known_not_affected`, `known_affected`, `fixed` y
  `under_investigation`; `flags[].label` como justificación (solo para sus
  `product_ids`); `threats[]` con `category == "impact"` como explicación
  (solo para sus `product_ids`); `notes[]` como contexto. Las etiquetas de
  `flags` desconocidas se ignoran con aviso. Los productos se resuelven por
  `product_tree.branches` y `relationships` (con protección ante ciclos).
- **OpenVEX (Ubuntu)**: `@context` debe declarar `openvex.dev/ns`; cada
  `statements[]` aporta `status`, `justification`, `impact_statement` y
  `status_notes`; los productos salen de `products[].@id` e
  `identifiers.purl`; el CVE de `vulnerability.name`. Un statement sin
  productos se omite con aviso. El nombre de paquete fuente se infiere del PURL
  `arch=source` del mismo statement cuando es inequívoco (misma versión y
  release normalizada).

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
│   ├── redhat.py        # Parser CSAF VEX 2.0
│   └── ubuntu.py        # Parser OpenVEX
├── rules/
│   ├── base.py          # Rule, RuleHit, AuditContext, ComparisonAssessment
│   ├── sin_razon.py     # Regla sin_razon
│   ├── disputada.py     # Regla disputada
│   └── registry.py      # Reglas activas en v0.1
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
`disputada`), `items` (`ReviewFinding[]`), `provider_status` (`provider`,
`cve`, `status`, `document_url`, `message`, `claims`) y `warnings`.

`claims_evaluated` cuenta las declaraciones `not_affected` que cubren algún
hallazgo y fueron evaluadas por las reglas; `review_items` cuenta los ítems
emitidos (una declaración puede generar dos ítems).

## Limitaciones conocidas (v0.1)

- Solo Red Hat y Ubuntu; solo reportes JSON de Trivy.
- Solo se emiten `sin_razon` y `disputada`.
- Sin alias de paquetes fuente entre distribuciones (`SOURCE_ALIASES` vacía).
- Sin coincidencia difusa de paquetes ni de versiones.
- Solo se auditan declaraciones `not_affected` que cubren directamente un
  componente del reporte mediante PURL; sin PURL no hay veredicto.
- Un reporte de Trivy filtrado con VEX y sin `--show-suppressed` no incluye los
  hallazgos ocultos, por lo que no pueden auditarse.
- La inferencia de paquete fuente en OpenVEX depende de que el statement
  incluya el PURL `arch=source`; si es ambiguo, no se infiere.

## Pruebas

```bash
python -m pytest
```

Las pruebas no usan red: los documentos se sirven con `httpx.MockTransport` o
desde una caché SQLite precargada con fixtures sintéticas de estructura
oficial. `tests/test_acceptance.py` cubre los cinco casos aprobados:

1. `not_affected` sin justificación ni explicación → `sin_razon`.
2. `not_affected` de Ubuntu con justificación e impacto frente a `fixed` de
   Red Hat para el mismo paquete fuente → `disputada`.
3. CVE sin declaración `not_affected` que cubra el paquete → sin veredicto,
   con aviso de cobertura.
4. Declaración respaldada por ambos proveedores y con razón → sin ítems.
5. `httpd` (Red Hat) frente a `apache2` (Ubuntu), sin alias → sin ítems, con
   aviso de comparación no concluyente.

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
