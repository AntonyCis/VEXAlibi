# Pull request

## Summary

<!-- What does this change do and why? Link related issues with "Closes #123". -->

Closes #

## Type of change

- [ ] Bug fix
- [ ] New feature (provider, rule, input, output)
- [ ] Documentation
- [ ] Tests or fixtures
- [ ] Maintenance / CI / dependencies
- [ ] Breaking change (describe below)

## How has this been tested?

<!-- Commands you ran and cases you covered. The suite must stay offline. -->

```bash
python -m pytest
```

## Checklist

- [ ] I read `CONTRIBUTING.md` and `CODE_OF_CONDUCT.md`.
- [ ] Tests were added or updated for the changed behavior.
- [ ] All tests pass locally (`python -m pytest`).
- [ ] The five acceptance cases still pass without changing their expected outcomes.
- [ ] Documentation (`README.md`, docstrings, `CHANGELOG.md`) was updated if needed.
- [ ] Changes use official format fields and do not add fuzzy or unverified matching.
- [ ] No secrets, internal artifact names or real customer data were added.
- [ ] Provider parsers stay tolerant of malformed entries and emit warnings instead of crashing.
- [ ] Cache changes preserve offline mode, conditional revalidation and non-caching of 404/invalid documents.

## Breaking changes or limitations

<!-- Describe any schema, CLI or behavior change users must know about. -->
