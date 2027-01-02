# Contributing to VEXAlibi

Thanks for your interest in improving VEXAlibi! Contributions of all sizes are
welcome: bug reports, documentation fixes, new VEX providers, new audit rules,
fixtures and tests.

By participating in this project you agree to abide by our
[Code of Conduct](CODE_OF_CONDUCT.md). All contributions are accepted under the
[MIT License](LICENSE).

## Ways to contribute

- **Report a bug** using the bug report issue form.
- **Request a feature** using the feature request issue form.
- **Report a security issue privately** — see [SECURITY.md](SECURITY.md). Do not
  open a public issue for security problems.
- **Send a pull request** for bug fixes, documentation, new providers or new
  rules.

## Development setup

Requirements: Python 3.12 or newer (the test suite is also run on 3.13).

```bash
git clone https://github.com/AntonyCis/VEXAlibi.git
cd VEXAlibi

python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate

python -m pip install -e ".[dev]"
python -m pytest
```

If your build backend cannot run in isolation, use:

```bash
python -m pip install -e ".[dev]" --no-build-isolation --no-deps
```

The test suite is **fully offline**: it uses `httpx.MockTransport` and SQLite
caches preloaded with synthetic fixtures. Do not add tests that require network
access. Run the whole suite before opening a pull request:

```bash
python -m pytest
```

To try the CLI against the fixtures without installing it:

```bash
python -m vexalibi --version
python -m vexalibi audit tests/fixtures/trivy/case2.json --help
```

## Project layout

```text
src/vexalibi/
├── cli.py          # Typer CLI
├── service.py      # Orchestration: input → documents → rules → report
├── cache.py        # SQLite cache (provider_documents)
├── matching.py     # PURL matching, distro normalization, source keys
├── models/         # Pydantic models and enums
├── inputs/         # Input adapters (Trivy)
├── providers/      # VEX providers (Red Hat CSAF, Ubuntu OpenVEX)
├── rules/          # Audit rules (sin_razon, disputada, respaldada, retirada) and registry
└── reports/        # JSON and terminal-table renderers
tests/
├── fixtures/       # Synthetic Trivy, CSAF and OpenVEX documents
├── test_acceptance.py
└── ...
```

## Contribution guidelines

### Formats and official sources

- Verify every field against the **official documentation** of Trivy, CSAF or
  OpenVEX. Do not invent fields or infer undocumented semantics.
- When adding a provider, implement `VexProvider` in `src/vexalibi/providers/`
  and normalize documents into `VexClaim` / `ClaimProduct`. Document the
  official URL pattern and the fields used in the module docstring and in
  `README.md`.
- Only fields and products explicitly scoped by the document may be used as
  evidence. For CSAF, `flags` and `threats` apply only to their `product_ids`.
- Parsers must tolerate malformed or unknown entries where safe: skip the
  entry, emit a warning, and keep processing the rest of the document. Raise
  `ProviderParseError` only when the document as a whole is unusable.

### Matching

- Coverage is based on PURL equality: ecosystem, namespace, package name,
  version and relevant qualifiers (`arch`, `distro`, `epoch`). A qualifier
  absent from the claim acts as a wildcard; a present qualifier must match.
- Do not add fuzzy matching or guess package names. Cross-vendor source keys
  are compared by normalized name only.
- `SOURCE_ALIASES` in `src/vexalibi/matching.py` is intentionally empty in
  v0.3. Adding an alias requires a verifiable source and tests that justify
  it, and must not weaken the conservative behavior of the `disputada` rule or
  the corroboration requirements of `respaldada`.
- Keep the Ubuntu `distro` normalization (`ubuntu-22.04` / `22.04` / `jammy`)
  covered by tests.

### Rules

- Rules are pure and deterministic: they receive an `AuditContext` and return a
  `RuleHit` or `None`. They must not perform network, disk or cache access.
- Every hit must include actionable `Evidence` with stable field paths,
  `counter_claims` when another provider's declarations dispute the finding,
  and `supporting_claims` when another provider corroborates it.
- A single claim may produce one finding per verdict; never merge or suppress
  a rule because another rule already matched the same declaration. The
  exception is `retirada`: it is exclusive and supersedes the other rules for
  a retired claim.
- Register new rules in `src/vexalibi/rules/registry.py` and document them in
  `README.md`. Add tests for both triggering and non-triggering cases.
- `sin_razon`, `disputada`, `respaldada` and `retirada` are the active
  verdicts in v0.3. Any change to their semantics requires an explicit design
  decision, tests and documentation.

### Cache and network

- Never cache verdicts or parsed claims; cache only raw provider documents and
  their HTTP metadata, keyed by `(provider, cve)`.
- Do not cache HTTP 404 responses, `csaf_withdrawn` documents or documents that
  fail validation.
- Preserve offline mode (`--offline` must never touch the network),
  conditional revalidation (`If-None-Match` / `If-Modified-Since`) and the
  stale-cache fallback with a warning on network, HTTP or parse failures.
- Red Hat `deletions.csv` is a large auxiliary feed consulted only after a
  `404` with a cached copy; do not download it for every CVE or persist it in
  SQLite. If it is unavailable or lacks the path, retain `http_404` evidence.
- Support CSAF 2.1 `csaf_withdrawn` according to the official Withdrawn profile
  (no `product_tree`/`vulnerabilities`, `tracking.revision_history` >= 2, a
  `description` note titled `Reasoning for Withdrawal` in English or a non-empty
  translated title) and return no claims for it.

### Inputs and output

- The Trivy adapter reads both `Results[].Vulnerabilities[]` and
  `Results[].ExperimentalModifiedFindings[]` with `Type == "vulnerability"`.
- Do not rely on Trivy's flattened `Statement` or `Source` fields to audit
  claims; always use the official provider catalogs.
- Changes to the JSON output shape or warning messages must update the README,
  the tests and, when breaking, `schema_version`.
- User-facing messages, warnings and code comments are currently in Spanish.
  Keep new strings consistent with the existing wording so tests and evidence
  remain stable. Issues, pull requests, community documents and commit
  messages are in English.

### Tests and fixtures

- Add focused unit tests next to the behavior you change and keep the ten
  acceptance cases in `tests/test_acceptance.py` passing without modifying
  their expected outcomes.
- Use synthetic CVE IDs (`CVE-2099-*`) in fixtures. Do not include real
  internal reports, hostnames, tokens or customer data.
- Fixtures must mirror the structure of official documents, without invented
  fields.
- Prefer `httpx.MockTransport` over any live HTTP call.

### Commits and pull requests

- Use clear, imperative commit messages. [Conventional Commits](https://www.conventionalcommits.org/)
  (for example `fix: ...`, `feat: ...`, `docs: ...`, `test: ...`) are
  encouraged.
- Keep each pull request focused on one topic and open it against `main`.
- Fill in the pull request template: what changed, why, how it was tested and
  any limitations.
- Update `CHANGELOG.md` under `Unreleased` for user-visible changes.
- CI runs the test suite on Python 3.12 and 3.13 on Linux and Windows. All
  checks must pass before review.

## Reporting bugs and requesting features

Use the issue forms in `.github/ISSUE_TEMPLATE/`. Include:

- `vexalibi --version`, Python version and operating system;
- the command you ran;
- a **minimal, sanitized** Trivy snippet or fixture that reproduces the
  problem (remove internal artifact names and paths);
- expected and actual behavior.

Please search existing issues first and remove any sensitive information from
logs and attachments.

## Security

Do not report security vulnerabilities in public issues. Follow
[SECURITY.md](SECURITY.md) instead.

## License

By submitting a contribution you agree that it is licensed under the MIT
License of this repository.
