# Auditex documentation

This index covers Auditex 2026.12.1, which continues the final planned 2.7 series under calendar versions, and separates operator guidance, the security model and contracts, and provenance material. Start
with the [repository README](../README.md) for a short overview and the
[runbook](development/runbook.md) for commands and local checks.

For repository changes, see [CONTRIBUTING.md](../.github/CONTRIBUTING.md). For product
questions and issue reports, see [SUPPORT.md](../.github/SUPPORT.md).

## Operator docs

- [Install Guide](guides/install-guide.md): step-by-step install from PyPI with pipx on Linux, macOS and WSL2, extras, first offline run, upgrade, uninstall and troubleshooting.
- [Commands and capabilities](guides/commands-and-capabilities.md): the full capability list, evidence and authorisation notes, source install and the main commands.
- [Product Manual](guides/product-manual.md): install, audit, probe, report, export, compare, customer packs, and MCP.
- [Setup Guide](guides/setup-guide.md): provider scopes, roles, admin steps, and generated setup plans.
- [Administrator Permission Guide](guides/admin-permission-guide.md): Microsoft 365 and Google Workspace access models.
- [Customer Handoff Guide](guides/customer-handoff-guide.md): pack contents, integrity checks, evidence review, and partial runs.
- [External Assessment Comparison](guides/external-assessments.md): offline Maester, ScubaGear and Monkey365 imports, evidence references, and cross-tool review.
- [Breach Sweep](guides/breach-sweep.md): the already-breached check, the found, clear and not-assessed answers, and what it cannot see.
- [Local Answer](guides/local-answer.md): the optional plain-language answer from a local model, the pinned models and what is downloaded.
- [AI Assessment](guides/ai-assessment.md): the optional rule-only assessment, current coverage, rule pre-checks and reading the result.
- [Troubleshooting Guide](guides/troubleshooting.md): local runtime, authentication, provider scope, report, and pack failures.

## Security model and contracts

- [Security and Privacy Model](reference/security-privacy.md): authorization boundary, read-only rules, no-content-read policy, local evidence, auth material, no telemetry, release integrity and adversarial test results.
- [Output Contract](reference/output-contract.md): finalized bundle artifacts, validation, evidence references, and MCP contract surfaces; [template explainer](reference/output-contract.md#explainer-additive-field-schema-2026-11-05).
- [API Call Catalog](reference/api-call-catalog.md): the API inventory and permission ledger used for customer review.
- [Framework Mappings](reference/framework-mappings.md): benchmark versions and sources, mapping method, baseline alignment, Secure Score reconciliation, and how to map a new rule.
- [Verify Command](reference/verify-command.md): `auditex verify` checks downloaded release files against SHA256SUMS, the SBOM, the signed release tag and PyPI provenance.

## Development

- [Runbook](development/runbook.md): source install, operator commands, the local and release check matrix, and publication.
- [Release Verification](development/release-verification.md): checking a release by hand: signed tag, byte-for-byte rebuild, SBOM and attestations.
- [Fuzzing](development/fuzzing.md): the coverage-guided harnesses, their oracles and the December 2026 campaign results.
- [Next target](development/next-target.md): the laptop run of the CE fix guide's local reader, not started.

## Legal

- [Trademarks](legal/trademarks.md)
- [Third-party notices](legal/third-party-notices.md): dependency and vendored-component notices.
- [NOTICE](../NOTICE) and [License](../LICENSE): Apache License 2.0 text.

## Provenance

- [Explainer Baselines](provenance/explainer-baselines.md): pinned CISA/Microsoft prose, attribution and extraction changes.
- [Provenance Notes](provenance/provenance.md): retained third-party and research provenance.

## Product boundary

Auditex's public audit, probe, report, export, MCP audit, and customer-pack verification surfaces are read-only with respect to production tenants and do not read mail or file body content. The `tenant-bootstrap/` directory is a separate lab helper for seeding and rehearsing test environments; follow its own scripts and keep its credentials and generated runs in its git-ignored `runs` and `.secrets` folders under `tenant-bootstrap`. It is never part of audit, report, export, or MCP flows.
