# Security Policy

## Auditex scope

Auditex is an authorized Microsoft 365 and Google Workspace audit toolkit. Its
public audit plane covers audit, probe, report, export, MCP audit tools, and
customer-pack creation and verification. Those operations must not write to a
production tenant or read Gmail or Exchange message bodies, or Drive,
SharePoint, or OneDrive file content.

Treat a violation of that boundary, exposure of tenant evidence or credentials,
or a defect that changes the trustworthiness of audit evidence as a security
issue. Each run writes two records for its read-only, no-content-read and
API-call claims. `data-handling.json` is a declaration: its content-read and
secret-capture fields are fixed values, not measurements. For Microsoft 365,
`api-inventory.json` also holds a ledger read back from the run's own audit log
of the requests and commands that were sent; for Google Workspace nothing
observes the calls, so both records are declarations. Neither replaces
reviewing the actual tenant authorization or deployment.

## Supported versions

| Version | Security fixes |
| --- | --- |
| 2026.12.x | Yes |
| 2.7.1 and earlier | No; upgrade to the latest 2026.12.x release |

Only the latest release series is supported: the `YYYY.M.x` releases of the month of the most recent release. From
2026.12.0 Auditex uses calendar versions (`YYYY.M.N`); 2026.12.0 continues the 2.7 series, and no further feature
releases are planned. Auditex stays available on PyPI and in this repository, and reports are still read at the
address below. A confirmed vulnerability is fixed in a new release where that is
practical; otherwise it is published as an advisory with its mitigation.

## Checking a release

Every release is a signed, annotated tag (`YYYY.M.N` from 2026.12.0, `vX.Y.Z` before) and a wheel and sdist on PyPI;
from 2026.12.0 a GitHub Release of the same name carries the same files with both SBOMs and `SHA256SUMS`.
`auditex verify` checks downloaded files against `SHA256SUMS`, the CycloneDX SBOM, the signed tag and the PEP 740
provenance ([verify command](../docs/reference/verify-command.md)), and
[release verification](../docs/development/release-verification.md) shows the same checks by hand, including a
byte-for-byte rebuild from the tag. A release whose files do not match is a security issue: report it as below.

## Private reporting

Email [contact+auditex@magrathean.uk](mailto:contact+auditex@magrathean.uk) with subject `SECURITY: Auditex`, or use **Report a vulnerability** on the repository's Security tab (GitHub private vulnerability reporting is enabled). Do not open a public issue, discussion or pull request for a suspected vulnerability.

Do not publish credentials, private keys, database dumps, signing certificates, or exploit details.

Include affected version/commit, platform, topology, reproduction steps, impact, and redacted evidence.

## Handling and disclosure

- We aim to acknowledge a report within 5 working days and to agree next steps after triage.
- We aim to release a fix, or to agree a revised date with the reporter, within 90 days of the report. Please keep details private until a fix is released or that date has passed.
- When a fix is released we publish a GitHub security advisory, request a CVE where the issue warrants one, and credit the reporter unless asked not to.
- These are targets, not guarantees. No fixed response or remediation time is promised unless a separate written agreement says so.

## Scope and safe harbour

Magrathean will not pursue a good-faith researcher for security disclosures that:
- Target non-production test systems or researcher-owned environments;
- Avoid persistence, destructive changes, denial of service, and access to personal or customer data;
- Report promptly and permit reasonable time for remediation;
- Do not condition non-disclosure on financial compensation.

We recognise good-faith security research only against your own installation of Auditex and a tenant you own or are authorised to test. Testing anyone else's tenant, account or data, or a Microsoft or Google service itself, is not authorised by this policy and is not covered by it.

## Excluded conduct

No safe harbour covers phishing, credential stuffing, accessing private production infrastructure, large-scale scanning, denial of service, or unlawful conduct.

## Assessment context

Auditex runs locally, sends no telemetry, and retains raw evidence in the selected output directory.
Metadata and settings can still contain personal data. Findings about raw
evidence exposure, secret handling, external telemetry, report or pack
integrity, authorization checks, unexpected mutating calls, unexpected
content reads, tenant text that escapes the MCP tenant-data fence (`⟦tenant data: …⟧`),
or release files that do not match their tag, SBOM or attestations are material
when reachable in the supported product paths.

The lab-only response plane and tenant-bootstrap helpers are outside the public
audit-only scope. Their presence does not weaken a finding that makes the
public audit plane mutate a production tenant.
