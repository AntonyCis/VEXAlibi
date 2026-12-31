# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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

[Unreleased]: https://github.com/AntonyCis/VEXAlibi/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/AntonyCis/VEXAlibi/releases/tag/v0.1.0
