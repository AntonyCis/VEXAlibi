# VEXAlibi

**English** | [Español](README.es.md)

[![CI](https://github.com/AntonyCis/VEXAlibi/actions/workflows/ci.yml/badge.svg)](https://github.com/AntonyCis/VEXAlibi/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

> Audit CLI for VEX `not_affected` claims from Red Hat and Ubuntu against Trivy JSON reports.

**VEXAlibi** is a Python CLI that audits VEX `not_affected` claims from the
official **Red Hat** (CSAF VEX 2.0) and **Ubuntu** (OpenVEX) catalogs against a
[Trivy](https://trivy.dev) JSON report and flags the claims worth reviewing.

It is not a replacement for Trivy or for the vendors: VEXAlibi does not decide
whether a CVE affects you. Its purpose is to narrow human review to claims
that (a) do not explain why the product is not affected, or (b) contradict
what another vendor publishes for the same CVE and source package.

> **v0.1**: only emits the `sin_razon` and `disputada` verdicts. The values
> `respaldada` and `retirada` exist in the `Verdict` enum as reserved for
> future versions, but are not emitted.
>
> CLI messages, warnings and verdict names are currently in Spanish. They are
> quoted literally in this document so you can match them against the output.

## Requirements

- Python 3.12 or newer (developed and tested on 3.13).
- Dependencies: `typer`, `pydantic`, `httpx`, `packageurl-python`, `rich`.
- Development only: `pytest`.

## Installation

From the repository root:

```bash
python -m pip install -e .
# If the build backend cannot run in isolation:
python -m pip install -e . --no-build-isolation --no-deps
```

For development:

```bash
python -m pip install -e ".[dev]"
python -m pytest
```

Without installing, you can also run it with
`PYTHONPATH=src python -m vexalibi`.

## Usage

```bash
vexalibi --version
vexalibi audit trivy-report.json
vexalibi audit trivy-report.json --format json
vexalibi audit trivy-report.json -f json -o vexalibi-report.json
vexalibi audit trivy-report.json --offline --cache ./cache.sqlite3
vexalibi audit trivy-report.json --refresh
vexalibi audit --help
```

### `audit` options

| Option | Description |
| --- | --- |
| `REPORT` | Path to the Trivy JSON report. Generate it with `trivy ... -f json`. To also audit findings hidden by VEX, add `--show-suppressed` when generating the report. |
| `-f`, `--format table\|json` | Output format. Defaults to `table`. |
| `-o`, `--output PATH` | Writes the report to a UTF-8 file (creating parent directories if needed). The confirmation message goes to stderr. |
| `--cache PATH` | Path to the SQLite cache database. Defaults to the platform cache location (see below). |
| `--offline` | Uses only documents already present in the cache; makes no network requests. |
| `--refresh` | Revalidates against the providers even if the cache is fresh. Mutually exclusive with `--offline`. |

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Audit completed (even if there are items to review or warnings). |
| `2` | Usage or input error: mutually exclusive options, missing report, invalid Trivy JSON, I/O or cache error. |

### Cache

The cache is a SQLite database with a `provider_documents` table keyed by
`(provider, cve)`. It stores the raw document and its metadata (`url`, `etag`,
`last_modified`, `fetched_at`, `http_status`, `content_type`, `content_sha256`,
`body`). **Verdicts are not cached**: every run parses and evaluates the
documents again, so a change in rules cannot be hidden by the cache.

- Default path: `%LOCALAPPDATA%\vexalibi\cache.sqlite3` on Windows;
  `$XDG_CACHE_HOME/vexalibi/cache.sqlite3` or `~/.cache/vexalibi/cache.sqlite3`
  elsewhere. The `VEXALIBI_CACHE_DB` environment variable overrides it.
- 24 h TTL. After that, documents are revalidated with `If-None-Match` /
  `If-Modified-Since`: a `304` refreshes the timestamp without downloading
  again; a `200` replaces the document.
- A `404` is **not cached** (the document may be published later). A downloaded
  document that fails format validation is not cached either.
- On a network error, an HTTP error (other than 404) or an invalid document,
  a valid cached copy is used as a fallback and a warning is emitted. Without a
  cached copy, that provider lookup becomes `error` in `provider_status` with
  the corresponding warning, without interrupting the audit.
- `--offline` only considers entries with `http_status == 200` usable. If the
  document is missing, the status is `not_found` with the message
  `sin documento en caché (modo offline)`.

## What VEXAlibi reviews

### Flow

1. Reads `Results[].Vulnerabilities[]` and also
   `Results[].ExperimentalModifiedFindings[]` with `Type == "vulnerability"`
   (findings hidden by VEX when Trivy ran with `--show-suppressed`). Findings
   are normalized to `ObservedFinding` and deduplicated by CVE and component
   (same canonical PURL, or same package and type combination when no usable
   PURL is available).
2. For each distinct CVE, fetches the official VEX document from each provider
   (cache or HTTP) and parses it into normalized `VexClaim` records (one per
   product).
3. Selects only the `not_affected` claims that directly cover a component in
   the report.
4. Runs the `sin_razon` and `disputada` rules on each selected claim.
5. Builds one `ReviewFinding` per (claim, verdict) pair and reports coverage
   and comparison warnings.
6. Emits a readable table or JSON (`schema_version: "vexalibi.report.v0.1"`).

Warnings are not verdicts. For example, `Cobertura: ninguna declaración
not_affected cubre los hallazgos de …` means there is nothing to audit for
that CVE, not that the CVE is safe.

### Rule `sin_razon`

Emitted when a `not_affected` claim that covers the component **provides no
usable reason**. A usable reason exists when either of these is present:

- a recognized VEX justification applicable to the product:
  `component_not_present`, `vulnerable_code_not_present`,
  `vulnerable_code_not_in_execute_path`,
  `vulnerable_code_cannot_be_controlled_by_adversary` or
  `inline_mitigations_already_exist`; or
- a non-empty `impact_statement` (OpenVEX) or `threats[]` entry with category
  `impact` (CSAF) that is not just a standalone severity word (`Moderate`,
  `High`, etc.). Phrases such as `Moderate severity` do count as text, but a
  structured label is always preferable.

`status_notes` and CVE notes do not replace the justification or the impact
statement. A structured label such as `vulnerable_code_not_present` counts even
though it is generic.

In the JSON output, `sin_razon` items include evidence for missing fields
(`FIELD_ABSENT`) and, when present, for impact texts that were rejected because
they were only a severity word (`FIELD_PRESENT`).

### Rule `disputada`

Emitted when another vendor contradicts the `not_affected` claim for the same
CVE and source package:

- Comparison is done on `(CVE, normalized source package name)`. Versions,
  releases and architectures are **not** compared.
- The other vendor's aggregate must be `vulnerable`: at least one `affected` or
  `fixed` claim, and no `not_affected` or `under_investigation` claim for that
  key. `no_afectado`, `mixto`, `en_investigacion` and `sin_declaracion` do not
  produce `disputada`.
- The target claim is excluded if its only justification is
  `component_not_present` (a component not being included does not contradict
  another vendor shipping it in their product).
- Without a shared source package key there is no `disputada`; the warning
  `Comparación no concluyente…` is emitted instead.

The rule is deliberately conservative: a divergence does not necessarily mean
an error, because versions or patches may differ across distributions. The
item includes the opposing claims in `counter_claims` and `COMPARISON` and
`FIELD_PRESENT` evidence.

If the same claim matches both rules, **two** items appear with the same
`claim_id` (one per verdict), each with its own evidence.

### Direct matching against the finding

- A claim covers a component by comparing PURLs: type, namespace, name,
  version and the relevant qualifiers (`arch`, `distro`, `epoch`). A qualifier
  missing from the claim acts as a wildcard; if present, the finding must
  match it.
- A claim PURL without a version does not cover findings (no version is
  assumed).
- For Ubuntu `deb` packages, `distro` is normalized between version and
  codename: `ubuntu-22.04`, `22.04` and `jammy` are equivalent. Trivy usually
  emits `distro=ubuntu-22.04`, while Ubuntu VEX documents use `jammy`.
- Ubuntu uses the PURLs from `products[]` (`@id` or `identifiers.purl`).
- Red Hat resolves component PURLs from `product_tree` (`branches` and
  `relationships`); platform PURLs and CPEs are kept as evidence but do not
  cover packages.
- If a finding has no PURL or an invalid one, a warning is emitted and no
  verdict is produced for it.

### Cross-vendor matching

Source package names are normalized to lowercase. An explicit
`SOURCE_ALIASES` table exists in `src/vexalibi/matching.py`, **intentionally
empty in v0.1**: unverified equivalences are not assumed and no fuzzy matching
is performed. For example, `openssh` ↔ `openssh` is comparable; `httpd` ↔
`apache2` is not and produces a comparison-inconclusive warning. Adding an
alias requires a test backing it.

### Coverage warnings

`service.py` adds warnings when:

- a CVE has findings but no `not_affected` claim covers them
  (`Cobertura: ninguna declaración not_affected cubre los hallazgos de …`);
- a target claim has no source key in common with the other vendor's claims
  for that CVE (`Comparación no concluyente para …`). If the other vendor has
  no document or publishes no claims for that CVE, there is simply no contrast
  and this warning is not added.

Warnings are deduplicated preserving order.

## Providers and formats

| Provider | Format | Official URL |
| --- | --- | --- |
| Red Hat | CSAF VEX 2.0 (`csaf_vex`) | `https://security.access.redhat.com/data/csaf/v2/vex/{YYYY}/cve-{YYYY}-{NNNN}.json` |
| Ubuntu | OpenVEX | `https://raw.githubusercontent.com/canonical/ubuntu-security-notices/main/vex/cve/{YYYY}/{CVE-YYYY-NNNN}.json` |

Only fields officially documented by Trivy, CSAF and OpenVEX are used; the
details of each mapping are in `src/vexalibi/providers/redhat.py` and
`src/vexalibi/providers/ubuntu.py`.

- **CSAF (Red Hat)**: `document.category` must be `csaf_vex`;
  `product_status.known_not_affected`, `known_affected`, `fixed` and
  `under_investigation`; `flags[].label` as justification (only for its
  `product_ids`); `threats[]` with `category == "impact"` as explanation (only
  for its `product_ids`); `notes[]` as context. Unknown `flags` labels are
  ignored with a warning. Products are resolved through
  `product_tree.branches` and `relationships` (with cycle protection).
- **OpenVEX (Ubuntu)**: `@context` must declare `openvex.dev/ns`; each
  `statements[]` entry provides `status`, `justification`, `impact_statement`
  and `status_notes`; products come from `products[].@id` and
  `identifiers.purl`; the CVE comes from `vulnerability.name`. A statement
  without products is skipped with a warning. The source package name is
  inferred from the statement's `arch=source` PURL when unambiguous (same
  version and normalized release).

VEXAlibi does not rely on Trivy's flattened `Statement` / `Source` fields:
Trivy keeps only the last VEX state per finding; in OpenVEX `Statement` is the
`justification` (losing `impact_statement` and `status_notes`) and in CSAF it
is the first impact `threat` (often just `"Moderate"` in Red Hat), and `Source`
is not a canonical provider identifier. That is why VEXAlibi queries the
official catalogs.

## Architecture

```text
src/vexalibi/
├── cli.py               # Typer CLI (audit, --version)
├── service.py           # Orchestration: input → documents → rules → report
├── cache.py             # SQLite cache (provider_documents)
├── matching.py          # PURLs, coverage, distro normalization, source keys
├── models/
│   ├── trivy.py         # Trivy report models
│   ├── findings.py      # Component, ObservedFinding
│   ├── vex.py           # ProviderDocument, VexClaim, ClaimProduct, SourceRef, enums
│   └── audit.py         # AuditContext/Report, Evidence, ReviewFinding, output models
├── inputs/trivy.py      # Trivy input adapter
├── providers/
│   ├── base.py          # VexProvider interface, fetching, cache, fallback
│   ├── redhat.py        # CSAF VEX 2.0 parser
│   └── ubuntu.py        # OpenVEX parser
├── rules/
│   ├── base.py          # Rule, RuleHit, AuditContext, ComparisonAssessment
│   ├── sin_razon.py     # sin_razon rule
│   ├── disputada.py     # disputada rule
│   └── registry.py      # Active rules in v0.1
└── reports/
    ├── json_report.py   # AuditReport JSON serialization
    └── table.py         # Rich table (ASCII box, cp1252-safe output)
```

Each layer is extensible without touching the others: a new provider
implements `VexProvider` and produces `VexClaim`; a new rule implements `Rule`
and is registered in `rules/registry.py`; a new output format consumes
`AuditReport`.

### Output model

`AuditReport` contains `schema_version`, `tool_version`, `generated_at`,
`input` (`path`, `sha256`, `artifact_name`, `artifact_type`), `summary`
(`findings`, `unique_cves`, `claims_evaluated`, `review_items`, `sin_razon`,
`disputada`), `items` (`ReviewFinding[]`), `provider_status` (`provider`,
`cve`, `status`, `document_url`, `message`, `claims`) and `warnings`.

`claims_evaluated` counts the `not_affected` claims that cover a finding and
were evaluated by the rules; `review_items` counts the emitted items (one claim
can produce two items).

## Known limitations (v0.1)

- Only Red Hat and Ubuntu; only Trivy JSON reports.
- Only `sin_razon` and `disputada` are emitted.
- No source package aliases across distributions (`SOURCE_ALIASES` is empty).
- No fuzzy package or version matching.
- Only `not_affected` claims that directly cover a report component through a
  PURL are audited; without a PURL there is no verdict.
- A Trivy report filtered with VEX and without `--show-suppressed` does not
  include hidden findings, so they cannot be audited.
- OpenVEX source package inference depends on the statement including the
  `arch=source` PURL; if it is ambiguous, nothing is inferred.

## Tests

```bash
python -m pytest
```

Tests do not use the network: documents are served with `httpx.MockTransport`
or from a SQLite cache preloaded with synthetic fixtures that mirror official
structures. `tests/test_acceptance.py` covers the five approved cases:

1. `not_affected` without justification or explanation → `sin_razon`.
2. Ubuntu `not_affected` with justification and impact against Red Hat `fixed`
   for the same source package → `disputada`.
3. CVE with no `not_affected` claim covering the package → no verdict, with a
   coverage warning.
4. Claim supported by both vendors and with a reason → no items.
5. `httpd` (Red Hat) against `apache2` (Ubuntu), with no alias → no items,
   with a comparison-inconclusive warning.

## Community and contributing

Contributions are welcome. Before opening an issue or a pull request, please
read:

- [`CONTRIBUTING.md`](CONTRIBUTING.md): development setup, architecture,
  guidelines for providers, rules, matching, cache, tests and the pull request
  process.
- [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md): community code of conduct
  (Contributor Covenant 2.1).
- [`SECURITY.md`](SECURITY.md): how to report vulnerabilities privately.
- [`CHANGELOG.md`](CHANGELOG.md): notable project changes.

Issue and pull request templates live in `.github/`. Continuous integration
(`.github/workflows/ci.yml`) runs the tests on Python 3.12 and 3.13 on Linux
and Windows, and Dependabot monitors dependencies weekly.

## License

MIT. See `LICENSE`.
