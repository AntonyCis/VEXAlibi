# Security Policy

## Supported versions

| Version | Supported          |
| ------- | ------------------ |
| 0.1.x   | :white_check_mark: |
| < 0.1   | :x:                |

## Reporting a vulnerability

Please **do not open a public issue** for security problems.

Report vulnerabilities privately through GitHub Security Advisories:

1. Go to the **Security** tab of
   [AntonyCis/VEXAlibi](https://github.com/AntonyCis/VEXAlibi).
2. Click **Report a vulnerability**.
3. Include the affected version (`vexalibi --version`), a description of the
   issue, reproduction steps, impact and any suggested fix.

You can also open the form directly at
<https://github.com/AntonyCis/VEXAlibi/security/advisories/new>.

Please remove tokens, internal artifact names, customer data and other
sensitive information from logs and attachments. Only share the minimum
sanitized input needed to reproduce the problem.

## What to expect

- We aim to acknowledge reports within a few business days.
- We will investigate, keep you informed of progress and coordinate disclosure
  with you before publishing a fix or advisory.
- Credit will be given in the advisory unless you prefer to remain anonymous.

## Scope

In scope:

- Vulnerabilities in VEXAlibi's code: CLI, input adapter, VEX parsers, matching,
  cache, HTTP fetching and report generation.
- Cases where untrusted input (a Trivy report, a provider document or cached
  data) causes code execution, path traversal, credential leakage, denial of
  service or silently incorrect audit verdicts.
- Supply-chain or dependency issues that affect the published package.

Out of scope:

- Inaccuracies, missing documents or disputed statements in the official VEX
  catalogs of Red Hat or Ubuntu. Report those to the corresponding vendor.
- Vulnerabilities in Trivy or in the scanned artifacts themselves.
- The tool's advisory verdicts being incomplete by design (see the limitations
  in `README.md`); those are regular bugs unless they have a security impact.

## A note on the tool's purpose

VEXAlibi is an audit assistant that helps prioritize human review of
`not_affected` VEX claims. It is not a vulnerability scanner, a compliance
boundary or a guarantee that an artifact is unaffected. Do not rely on it as
the only control for release decisions.
