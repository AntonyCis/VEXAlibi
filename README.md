# VEXAlibi

**English** | [Español](README.es.md)

[![CI](https://github.com/AntonyCis/VEXAlibi/actions/workflows/ci.yml/badge.svg)](https://github.com/AntonyCis/VEXAlibi/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

> Audit CLI for VEX `not_affected` claims from Red Hat and Ubuntu against Trivy JSON reports.

**VEXAlibi** is a Python CLI that audits VEX `not_affected` claims from the
official **Red Hat** (CSAF VEX 2.0/2.1) and **Ubuntu** (OpenVEX) catalogs
against a [Trivy](https://trivy.dev) JSON report and flags the claims worth
reviewing.

It is not a replacement for Trivy or for the vendors: VEXAlibi does not decide
whether a CVE affects you. Its purpose is to narrow human review to claims
that (a) do not explain why the product is not affected, (b) contradict what
another vendor publishes for the same CVE and source package, (c) are
corroborated by both vendors, or (d) were retired.

> **v0.3**: emits the four verdicts `sin_razon`, `disputada`, `respaldada` and
> `retirada`, including Red Hat retirements recorded in `deletions.csv` or
> signalled by the CSAF 2.1 `csaf_withdrawn` profile. The JSON report uses
> `schema_version: "vexalibi.report.v0.3"`.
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
  again; a `200` with different content replaces the document. During that
  replacement, the previous cached copy is parsed and compared with the new one
  to detect retired `not_affected` claims.
- A `404` is **not cached** (the document may be published later). A downloaded
  document that fails format validation is not cached either. If a valid `200`
  copy existed in the cache and the provider now returns `404`, the old claims
  are evaluated as `retirada` in that run and the cache entry is invalidated so
  the retired document is not served again. For Red Hat, that same `404` with a
  cached copy also consults the official
  `https://security.access.redhat.com/data/csaf/v2/vex/deletions.csv`; if the
  document path is listed there, the retirement evidence is `deleted` with the
  deletion timestamp instead of `http_404`. The feed is loaded on demand only
  in that case, reused in memory for up to 24 h by the same provider instance,
  and never stored in SQLite. If the feed fails or the path is absent, the
  evidence falls back to `http_404`.
- A `csaf_withdrawn` document (CSAF 2.1 Withdrawn profile) is valid but is not
  cached. If a valid `200` copy existed in the cache, its old `not_affected`
  claims are evaluated as `retirada` with `withdrawn` evidence and the reason
  from `document.notes`; the cache entry is invalidated. `provider_status`
  reports `withdrawn`.
- On a network error, an HTTP error (other than the 404/withdrawn cases above)
  or an invalid document, a valid cached copy is used as a fallback and a
  warning is emitted. Without a cached copy, that provider lookup becomes
  `error` in `provider_status` with the corresponding warning, without
  interrupting the audit.
- `--offline` only considers entries with `http_status == 200` usable. If the
  document is missing, the status is `not_found` with the message
  `sin documento en caché (modo offline)`. Offline mode can still detect
  OpenVEX same-document retirement, but not changes between document versions,
  a new `404`/`deleted` feed entry or a retrieved `csaf_withdrawn` document.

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
   the report, including claims from a previous cached copy that are now
   retired.
4. Runs `sin_razon`, `disputada`, `respaldada` and `retirada`. `retirada` is
   exclusive: a retired claim is not evaluated by the other rules. OpenVEX
   statements superseded within the same document are ignored in cross-vendor
   comparisons.
5. Builds one `ReviewFinding` per (claim, verdict) pair and reports coverage
   and comparison warnings.
6. Emits a readable table or JSON (`schema_version: "vexalibi.report.v0.3"`).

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

### Rule `respaldada`

Emitted for a `not_affected` claim that covers a finding when **all** of these
hold:

- it has a usable reason (the same check as `sin_razon`: a recognized
  justification or a usable impact explanation);
- it is not retired;
- there is at least one comparison with another provider for the shared source
  package key; and
- **every** existing comparison for shared source keys has aggregate
  `no_afectado` (no `vulnerable`, `mixto`, `en_investigacion` or
  `sin_declaracion`).

Thus `respaldada` is a positive verdict: the claim explains itself and the other
vendor also classifies the same CVE and source package as not affected. It is
not emitted merely for “having no problems”: if the other provider has no
document or no comparable source key, or reports `under_investigation`/`mixed`,
there is no `respaldada` (and the inconclusive-comparison warning still applies
when no source key is shared). It is mutually exclusive with `sin_razon` and
`disputada` for the same claim.

In the JSON output, `respaldada` items include `FIELD_PRESENT` evidence for the
claim's own justification/impact, `COMPARISON` evidence with value
`no_afectado`, and the corroborating declarations in `supporting_claims`.

### Rule `retirada`

Emitted when a `not_affected` claim that covered a finding is no longer in force
in the provider's official catalog. It is detected in four ways:

1. **OpenVEX substitution within the same document**: a later statement for the
   same CVE and product (ordered by effective timestamp, with the later entry in
   `statements[]` winning ties) has a status other than `not_affected`
   (`affected`, `fixed` or `under_investigation`). The current statement
   replaces the earlier one. This works offline.
2. **Document revision (diff with cache)**: a valid `200` cached copy existed and
   the new download has different content. For each `not_affected` claim in the
   previous copy that covers a report finding, product identity is compared by
   canonical PURL (or `product_id` when there is no PURL): if the product is
   still `not_affected`, nothing is emitted; if it appears with another status,
   `retirada` carries that new status and its `claim_id`; if the product is
   gone, `retirada` carries `absent`.
3. **Unpublished document (`404` after a cached `200`)**: each previous
   `not_affected` claim covering a finding becomes `retirada` with `http_404`
   evidence, or with `deleted` plus the deletion timestamp when Red Hat's
   `deletions.csv` confirms the removal. The cache entry is then deleted.
4. **CSAF 2.1 Withdrawn (`csaf_withdrawn` after a cached `200`)**: Red Hat (or
   any CSAF 2.1 provider served by the parser) may answer `200` with a document
   in the Withdrawn profile (no `product_tree` or `vulnerabilities`, a
   `Reasoning for Withdrawal` note, at least two revision-history entries). Its
   previous claims become `retirada` with `withdrawn` evidence and the
   withdrawal reason. The withdrawn document is not cached and the cache entry
   is deleted.

`retirada` is exclusive and takes precedence over the other rules for that
claim. The item's declaration is the **old** `not_affected` claim (its
`claim_id`, version and URL). Each item has `RETIREMENT` evidence whose `value`
is `fixed`, `affected`, `under_investigation`, `absent`, `http_404`, `deleted`
or `withdrawn`; `claim_id` points to the replacement statement when it exists
and `other_claim_ids` lists the retired declaration. For `withdrawn`,
`field_path` is `/document/category`; `deleted` and `withdrawn` include their
detail (timestamp or reason) in the evidence message. If retirement items cover
the findings of a CVE, the coverage warning for that CVE is not added.

Retirement detection between document versions depends on having a previous
valid copy in the cache and reaching the network (TTL expiry or `--refresh`). A
fresh installation or a `404` without any cached copy cannot distinguish a
never-published document from a retired one. Red Hat's `deletions.csv` is a
best-effort confirmation for a `404` with a cached copy; `csaf_superseded` is
not treated as a withdrawal.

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
empty in v0.3**: unverified equivalences are not assumed and no fuzzy matching
is performed. For example, `openssh` ↔ `openssh` is comparable; `httpd` ↔
`apache2` is not and produces a comparison-inconclusive warning. Adding an
alias requires a test backing it.

### Coverage warnings

`service.py` adds warnings when:

- a CVE has findings but no `not_affected` claim covers them
  (`Cobertura: ninguna declaración not_affected cubre los hallazgos de …`). The
  warning is omitted when `retirada` items already cover the findings of that
  CVE;
- a target claim has no source key in common with the other vendor's claims
  for that CVE (`Comparación no concluyente para …`). If the other vendor has
  no document or publishes no claims for that CVE, there is simply no contrast
  and this warning is not added. Retired claims are not compared.

Warnings are deduplicated preserving order.

## Providers and formats

| Provider | Format | Official URL |
| --- | --- | --- |
| Red Hat | CSAF VEX 2.0 (`csaf_vex`) / CSAF 2.1 (`csaf_withdrawn`) | `https://security.access.redhat.com/data/csaf/v2/vex/{YYYY}/cve-{YYYY}-{NNNN}.json` |
| Red Hat | Deleted documents list | `https://security.access.redhat.com/data/csaf/v2/vex/deletions.csv` |
| Ubuntu | OpenVEX | `https://raw.githubusercontent.com/canonical/ubuntu-security-notices/main/vex/cve/{YYYY}/{CVE-YYYY-NNNN}.json` |

Only fields officially documented by Trivy, CSAF and OpenVEX are used; the
details of each mapping are in `src/vexalibi/providers/redhat.py` and
`src/vexalibi/providers/ubuntu.py`.

- **CSAF (Red Hat)**: `document.category` may be `csaf_vex` or
  `csaf_withdrawn`. For `csaf_vex`: `product_status.known_not_affected`,
  `known_affected`, `fixed` and `under_investigation`; `flags[].label` as
  justification (only for its `product_ids`); `threats[]` with
  `category == "impact"` as explanation (only for its `product_ids`);
  `notes[]` as context. Unknown `flags` labels are ignored with a warning.
  Products are resolved through `product_tree.branches` and `relationships`
  (with cycle protection). For `csaf_withdrawn`, the parser enforces the CSAF
  2.1 Withdrawn profile: no `product_tree` or `vulnerabilities`,
  `tracking.id`, at least two `tracking.revision_history` entries, and exactly
  one `description` note with `Reasoning for Withdrawal` as its title for
  English/unspecified documents (non-empty translated title otherwise). It
  produces no claims and carries the note text as the withdrawal reason.
  `deletions.csv` has the documented two-column format (relative VEX path and
  RFC 3339 timestamp) and is only read as a best-effort confirmation after a
  Red Hat `404` with a cached copy.
- **OpenVEX (Ubuntu)**: `@context` must declare `openvex.dev/ns`; each
  `statements[]` entry provides `status`, `justification`, `impact_statement`
  and `status_notes`; products come from `products[].@id` and
  `identifiers.purl`; the CVE comes from `vulnerability.name`. A statement
  without products is skipped with a warning. The source package name is
  inferred from the statement's `arch=source` PURL when unambiguous (same
  version and normalized release). Statements are ordered by effective
  timestamp (statement timestamp or document timestamp), with the later array
  position winning ties; a later statement overrides an earlier one for the
  same product. Each CSAF product has a single status, so Red Hat retirements
  are observed through revised documents, `404` confirmed by `deletions.csv`,
  or a `csaf_withdrawn` document.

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
│   ├── redhat.py        # CSAF VEX 2.0/2.1 parser and deletions.csv lookup
│   └── ubuntu.py        # OpenVEX parser
├── rules/
│   ├── base.py          # Rule, RuleHit, AuditContext, ComparisonAssessment, RetirementAssessment
│   ├── sin_razon.py     # sin_razon rule
│   ├── disputada.py     # disputada rule
│   ├── respaldada.py    # respaldada rule
│   ├── retirada.py      # retirada rule and version-comparison helpers
│   └── registry.py      # Active rules in v0.3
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
`disputada`, `respaldada`, `retirada`), `items` (`ReviewFinding[]`),
`provider_status` (`provider`, `cve`, `status`, `document_url`, `message`,
`claims`) and `warnings`.

`ReviewFinding` includes `declaration`, `evidence`, `counter_claims` (for
`disputada`) and `supporting_claims` (for `respaldada`). `EvidenceKind` includes
`RETIREMENT` (added in v0.2). `provider_status[].status` is `ok`, `not_found`,
`withdrawn` or `error`.

`claims_evaluated` counts the `not_affected` claims that cover a finding and
were evaluated, including claims from a previous cached copy that produced a
`retirada` verdict. `review_items` counts items requiring review:
`sin_razon + disputada + retirada`; `respaldada` is positive and does not add to
`review_items`. One claim can produce two review items (`sin_razon` and
`disputada`).

## Known limitations (v0.3)

- Only Red Hat and Ubuntu; only Trivy JSON reports.
- No source package aliases across distributions (`SOURCE_ALIASES` is empty).
- No fuzzy package or version matching.
- Only `not_affected` claims that directly cover a report component through a
  PURL are audited; without a PURL there is no verdict.
- `respaldada` requires corroboration from another provider's `not_affected`
  claim for the same source package key; with a single provider it is never
  emitted.
- Cross-version `retirada` detection requires a previous valid `200` copy in the
  cache and a network revalidation (TTL expiry or `--refresh`). A fresh
  installation or offline mode can only detect OpenVEX same-document
  substitution. A `404` without a cached copy is reported as `not_found`, not as
  `retirada`.
- Red Hat's `deletions.csv` is only consulted on demand for a `404` when a
  previous valid copy is cached. The feed is large (~15 MB), is not persisted
  in SQLite, and cannot be consulted in offline mode; if it is unavailable or
  lacks the path, retirement evidence falls back to `http_404`. A
  `csaf_withdrawn` document only produces `retirada` when it is fetched on
  revalidation and a previous valid copy exists; `csaf_superseded` is not
  treated as a withdrawal.
- A Trivy report filtered with VEX and without `--show-suppressed` does not
  include hidden findings, so they cannot be audited.
- OpenVEX source package inference depends on the statement including the
  `arch=source` PURL; if it is ambiguous, nothing is inferred.

## Tests

```bash
python -m pytest
```

Tests do not use the network: documents and feeds are served with
`httpx.MockTransport` or from a SQLite cache preloaded with synthetic fixtures
that mirror official structures. `tests/test_acceptance.py` covers the ten
approved cases:

1. `not_affected` without justification or explanation → `sin_razon`.
2. Ubuntu `not_affected` with justification and impact against Red Hat `fixed`
   for the same source package → `disputada`.
3. CVE with no `not_affected` claim covering the package → no verdict, with a
   coverage warning.
4. Claims with a usable reason corroborated by both vendors → two
   `respaldada` items, zero review items.
5. `httpd` (Red Hat) against `apache2` (Ubuntu), with no alias → no items,
   with a comparison-inconclusive warning.
6. OpenVEX document where a later statement changes `not_affected` to `fixed`
   for the same product → `retirada`.
7. Cached document updated from `not_affected` to `fixed` in a new revision →
   `retirada` with the old declaration and the new status as evidence.
8. Cached document that now returns HTTP `404` → `retirada` with `http_404`
   evidence, cache entry invalidated, no coverage warning.
9. Cached Red Hat document that now returns HTTP `404` and is listed in
   `deletions.csv` → `retirada` with `deleted` evidence and deletion timestamp,
   cache entry invalidated, no coverage warning.
10. Cached Red Hat document replaced by a CSAF 2.1 `csaf_withdrawn` document →
    `retirada` with `withdrawn` evidence and the withdrawal reason,
    `provider_status` `withdrawn`, cache entry invalidated.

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
