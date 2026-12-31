# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] - 2026-12-31

### Added

- `respaldada` verdict: emitted for a `not_affected` claim with a usable reason
  that is not retired, has at least one cross-vendor comparison for a shared
  source-package key, and all of its comparisons have aggregate
  `no_afectado`. Findings now include `supporting_claims` plus `FIELD_PRESENT`
  and `COMPARISON` evidence.
- `retirada` verdict, exclusive for retired claims, detected by:
  - a later OpenVEX statement in the same document for the same CVE and
    product with a status other than `not_affected` (ordered by effective
    timestamp, tie-broken by statement position; works offline);
  - a document revision compared with a previous valid `200` cache entry, with
    `fixed` / `affected` / `under_investigation` / `absent` evidence;
  - an HTTP `404` after a cached `200`, with `http_404` evidence and cache
    entry invalidation.
- New `EvidenceKind.RETIREMENT` evidence with value, replacement `claim_id`
  when present, and the retired declaration in `other_claim_ids`.
- New `schema_version` `vexalibi.report.v0.2` with `respaldada` and `retirada`
  summary counters and four-verdict table styles.
- `SQLiteCache.delete()` and `FetchOutcome.previous_document` for comparing
  document revisions and handling retired documents.
- Acceptance cases 6–8 covering OpenVEX same-document retirement, revision
  diff retirement, `absent` retirement and HTTP 404 retirement.

### Changed

- Cross-vendor comparisons now use only effective declarations; superseded
  OpenVEX statements are ignored.
- `review_items` now counts `sin_razon + disputada + retirada`; `respaldada` is
  excluded. `claims_evaluated` includes retired declarations evaluated from a
  previous cached copy.
- Coverage warnings are omitted for CVEs whose findings are covered by
  `retirada` items, and retired claims are not compared across providers.
- Test suite expanded to 234 tests.

## [0.1.0] - 2026-12-31

### Added

- Initial public release of VEXAlibi, a CLI that audits VEX `not_affected`
  claims from Red Hat and Ubuntu against Trivy JSON reports.
- Trivy input adapter that reads `Results[].Vulnerabilities[]` and
  `Results[].ExperimentalModifiedFindings[]` (`Type == "vulnerability"`) and
  normalizes findings into `ObservedFinding` records.
- Red Hat provider for official CSAF VEX 2.0 documents, including product
  resolution through `product_tree.branches` and `relationships` and
  per-product `flags` and `threats`.
- Ubuntu provider for official OpenVEX documents, including product PURLs and
  source-package name inference from `arch=source` PURLs.
- Direct PURL matching by ecosystem, namespace, package, version and relevant
  qualifiers (`arch`, `distro`, `epoch`), with `distro` normalization between
  Ubuntu version and codename (`ubuntu-22.04` / `22.04` / `jammy`).
- Cross-vendor source-package comparison without fuzzy matching
  (`SOURCE_ALIASES` is empty in v0.1).
- Audit rules:
  - `sin_razon`: flags `not_affected` claims with no recognized justification
    and no usable impact statement.
  - `disputada`: flags `not_affected` claims when the other vendor reports
    `affected` or `fixed` for the same CVE and source package.
- SQLite cache (`provider_documents`, keyed by `(provider, cve)`) with a 24 h
  TTL, `ETag` / `Last-Modified` revalidation, offline mode and stale-cache
  fallback. HTTP 404 responses and invalid documents are not cached.
- Terminal table and versioned JSON report (`vexalibi.report.v0.1`) with
  evidence, counter-claims, provider status, summaries and coverage warnings.
- Typer CLI: `vexalibi audit` with `--format`, `--output`, `--cache`,
  `--offline`, `--refresh` and `--version`.
- Offline test suite (209 tests) including five acceptance cases and synthetic
  fixtures for Trivy, Red Hat CSAF and Ubuntu OpenVEX.
- Community documentation: README, CONTRIBUTING, Code of Conduct, Security
  Policy, issue forms, pull request template, CI workflow and Dependabot.
- English README as the primary documentation, with a Spanish translation in
  `README.es.md`.

[Unreleased]: https://github.com/AntonyCis/VEXAlibi/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/AntonyCis/VEXAlibi/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/AntonyCis/VEXAlibi/releases/tag/v0.1.0
