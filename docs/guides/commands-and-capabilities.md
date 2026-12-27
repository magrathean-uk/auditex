# Commands and capabilities

The full capability list, the evidence and authorisation notes, the source install and the main commands, moved here from the README. The [product manual](product-manual.md) walks through the same workflows step by step, and the [install guide](install-guide.md) covers installing from PyPI.

## Scope

Auditex is a Python CLI and MCP toolkit for read-only Microsoft 365 and Google Workspace tenant audits. It collects local evidence, normalizes results, and produces report, export, comparison, and customer handoff artifacts. It runs on your own computer and sends no telemetry.

The public audit surface does not write to production tenants. It also does not read message bodies or file contents in audit mode. The separate `tenant-bootstrap/` kit is for lab setup and rehearsal; treat it as a writable lab tool with its own credentials, outputs, and safeguards, kept out of audit, report, export, and MCP flows. `AGENTS.md` has the rules.

Auditex's final planned feature series is complete. It stays on PyPI and in this repository under the Apache License 2.0, and security reports are still read at contact+auditex@magrathean.uk (see [the security policy](https://github.com/magrathean-uk/auditex/blob/main/.github/SECURITY.md)).

## What is included

- Microsoft 365 collection through the `auditex` and `azure-tenant-audit` CLIs.
- Google Workspace collection through the optional `google` dependencies.
- Guided setup and audit flows, capability probes, and diagnostics. Microsoft 365 is audited one way: as a reader app that signs in with a certificate.
- Offline fixtures for contract checks and demonstrations.
- Report rendering, CSV/JSON and other exporters, comparison and drift gates, customer handoff packs, and a local MCP server.
- Rule-only answers to the CISA SCuBA baselines: the 102 Microsoft 365 policies (spec v3.9.1) and the 138 Google Workspace policies (ScubaGoggles v1.1.0), each with a fixed reason. Evidence that could not be read never counts as a pass.
- Offline imports and control-by-control review of Maester, ScubaGear and Monkey365 JSON assessments, with source hashes and strict tenant identity checks.
- Read-only privilege graph: potential routes from users, groups and applications to tier-0 control, with evidence per hop, explicit unverified prerequisites and candidate breakpoints.
- A breach sweep for signs that a tenant was already compromised: `auditex run --collector-preset breach-sweep` for Microsoft 365 and `auditex google run --collector-preset breach-sweep` for Google Workspace. Each signal reads found, clear, partial or not assessed, and only for the period the logs still cover. See the [breach sweep guide](breach-sweep.md).
- Detection coverage ("could this tenant see an attack?") and the tenant's public footprint, including MTA-STS and TLS-RPT.
- Mapping of findings to CIS Microsoft 365 Foundations v7, CISA SCuBA, Microsoft Secure Score, Zero Trust, the Microsoft cloud security benchmark, and the NCSC Cyber Essentials requirements (v3.3). A mapping shows which control a finding relates to; it is not an assessment against that framework. For Cyber Essentials, device-side requirements show as manual or assessor-tested, the ones Intune and Exchange Online evidence in part (updates, anti-malware) show as partial, and tenant-backed ones never read pass. See [framework mappings](https://github.com/magrathean-uk/auditex/blob/main/docs/reference/framework-mappings.md).
- `auditex demo`, a guided walkthrough on a fictional company, and `auditex report explorer`, a self-contained interactive HTML view of any run.
- `auditex verify`, which checks downloaded release files against `SHA256SUMS`, the CycloneDX SBOM, the signed release tag and PyPI provenance. From 2.7.0, releases are reproducible byte for byte from their tag and are published through PyPI Trusted Publishing with attestations; earlier releases have no attestations. See [release integrity](../reference/security-privacy.md#release-integrity).

The package needs Python 3.11, 3.12, 3.13, 3.14 or 3.15. Its required runtime dependencies are `requests`, `msal` and `cryptography`. The Exchange Online, Defender and data loss prevention checks of a Microsoft 365 audit also need PowerShell 7 (7.6 or later for module 3.10.0 and newer) and the ExchangeOnlineManagement module 3.8.0 or later on the audit machine (`auditex doctor` shows `Exchange ready: yes`); the [setup guide](setup-guide.md) has the steps. Google Workspace, MCP support and the local answer are optional extras.

## Evidence, not a certificate

An Auditex report is evidence from an automated, read-only run. It is not a certificate, an assurance opinion, a penetration test or legal advice, and it does not show that a tenant is secure or that it meets Cyber Essentials, a CIS Benchmark, the CISA SCuBA baselines or any other standard. It covers only what the run could read with the access it was given; the coverage gaps are recorded in the report and are part of the result. A person still makes the judgement.

Run Auditex only against a tenant you own or have the owner's written authorisation to audit. A run folder holds personal data about the tenant's users (names, addresses, sign-in records and similar); whoever runs the audit is responsible for handling it lawfully. See [the security and privacy model](https://github.com/magrathean-uk/auditex/blob/main/docs/reference/security-privacy.md).

## Install from source (contributors)

To change Auditex or run its checks, install from a source checkout:

```bash
git clone https://github.com/magrathean-uk/auditex.git
cd auditex
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[test]'
auditex doctor --json
```

Run the repository commands below from inside the `auditex` folder. The activation line is for Linux and macOS.

Optional dependencies:

```bash
python -m pip install -e '.[google]'
python -m pip install -e '.[mcp]'
```

Useful repository checks are:

```bash
make lint
make test
make contract-smoke
./scripts/oss-taint-scan.sh
```

`make contract-smoke` runs an offline sample and checks the finalized bundle contract. See [the runbook](https://github.com/magrathean-uk/auditex/blob/main/docs/development/runbook.md) for the complete local and release check matrix.

## Main commands

Try the whole flow on a fictional company without touching any tenant:

```bash
auditex demo
```

`auditex demo` replays a synthetic tenant offline, then walks through access planning, findings, evidence, attack paths, and a checksum-verified customer pack, and writes an interactive HTML explorer. Use `--no-pause` for an unattended run.

Generate a provider-specific permission and scope plan before requesting access:

```bash
auditex setup-guide m365 --collector-preset full --format md
auditex setup-guide google --collector-preset everything --format md
```

Guided operator flow:

```bash
auditex guided-run
auditex guided-run --flow app-audit
```

The guided flow audits as the reader app and creates nothing in the tenant. It reads the selection of the `global-reader` profile; add `--collector-preset full` to read all that the plan for `full` grants. The tenant administrator sets the app up once; every permission and setting is in [Reader app permissions](https://github.com/magrathean-uk/auditex/blob/main/docs/guides/reader-app-permissions.md).

Offline runs contact no tenant and need no credentials:

```bash
auditex run --offline --tenant-name demo --out outputs/offline
```

The run writes its own folder inside `--out`, named with the tenant and a timestamp (for example
`outputs/offline/demo-run_20261121_225532`). That folder is the `<run-dir>` the commands below take.

```bash
auditex google run --offline --sample examples/google_workspace_sample.json \
  --domain example.com --tenant-name demo --out outputs/google
```

For an authorized live Microsoft 365 audit, use the reader app with its certificate. The key file must be readable only by you; an encrypted key takes `--certificate-password-file` or `--certificate-password-env`, never the password itself:

```bash
auditex run --tenant-name CONTOSO --tenant-id contoso.onmicrosoft.com \
  --client-id <app-id> --certificate-path ~/audit-keys/auditex-reader.pem \
  --certificate-thumbprint <sha1-thumbprint> \
  --auditor-profile global-reader --collector-preset full --out outputs/live
```

Use `auditex probe live --collector-preset full` after permission changes to identify capability blockers before a run with that preset, and follow the generated setup guide.

Google Workspace supports domain-wide delegation and OAuth. The full Google path requires the optional dependencies and provider credentials kept outside the repository:

```bash
auditex google doctor --json
auditex google probe --auth domain-delegation --domain example.com \
  --service-account-key /path/to/service-account.json --subject admin@example.com
```

## Read a run and prepare a handoff

External Microsoft assessment reports can also be reviewed locally with
`auditex assessment import` and `auditex assessment compare`. See
[external assessment comparison](https://github.com/magrathean-uk/auditex/blob/main/docs/guides/external-assessments.md) for
supported formats, evidence references and comparison limits.

Each finalized run contains a manifest, summary, report pack, evidence index, AI context, and validation result. The current contract version is recorded in `run-manifest.json`; required files and evidence rules are documented in [the output contract](https://github.com/magrathean-uk/auditex/blob/main/docs/reference/output-contract.md).

For an optional rule-only SCuBA assessment, `auditex assess <run-dir>` has
value rules for all 102 catalogue policies across Entra ID, Exchange Online, Power BI, Power Platform, Defender,
SharePoint and Teams. On a Google Workspace run it answers the 138 ScubaGoggles v1.1.0 policies with value rules;
ScubaGoggles leaves 17 of them to a manual check; Auditex has a rule for three of those (GEMINI 3.1, 3.2 and 4.1), and the other 14 always read not assessed. Rule availability does not guarantee a verdict: available evidence, the adapter and
permissions determine whether a policy can be assessed. A policy without a rule reports not assessed
(`rule_not_implemented`): "Not assessed: Auditex has no rule for this policy yet."
Assessment runs locally from the run bundle; no endpoint or model name is involved.
Assessments can attach deterministic template explanations to supported rule results. JSON, Markdown and HTML reports show them when present; findings are unchanged.
Each policy's status is in the run's `model_assessment.json`; see [AI assessment](https://github.com/magrathean-uk/auditex/blob/main/docs/guides/ai-assessment.md#run-and-read-the-result) for coverage and output.

For an optional plain-language answer, `auditex explain <run-dir>` (or `auditex run ... --explain`) has a local model say
what is wrong in the tenant, the most severe first, and what is right. The value rules still decide every verdict and the
order; the model only selects prepared sentences, Auditex renders every word, and a selection that fails the checks shows
fixed text. It needs the optional `local-answer` extra and downloads one pinned model file from Hugging Face on first
use, under that model's own licence, then runs offline: nothing about the run or the tenant is sent anywhere. See
[the local answer guide](https://github.com/magrathean-uk/auditex/blob/main/docs/guides/local-answer.md).

```bash
auditex report render <run-dir> --format md
auditex report api-calls <run-dir> --format md
auditex report permissions <run-dir> --format md
auditex report proof-table <run-dir> --format md
auditex report ce-plus <run-dir> --format md
auditex report customer-pack <run-dir> --output-dir customer-pack
auditex report verify-pack customer-pack
auditex report explorer <run-dir>
auditex report explorer <run-dir> --compare <previous-run-dir>
auditex compare --run-dir run-a --run-dir run-b
auditex export list
```

Start customer review with the handoff output, then inspect the API and permission ledgers, proof table, `data-handling.json`, and `validation.json`. Partial runs should be explained with their blocker and readiness artifacts rather than presented as complete coverage.

## MCP

Run the local MCP server after installing the `mcp` extra:

```bash
auditex-mcp
```

By default the server lists only offline read tools: inventory and contract inspection, run summaries and comparisons, reports and proof tables, customer-pack verification, the list of exporters, notification previews, rules, and setup guides. The tools that write local files or reach a service (offline validation, Microsoft 365 and Google Workspace audits and probes, and the Google diagnostics) appear only when you start it with this switch or with `AUDITEX_MCP_ENABLE_ACTIVE_TOOLS=1`:

```bash
auditex-mcp --enable-active-tools
```

Audit operations retain the same read-only and no-content-read boundary as the CLI. Every tenant string a tool returns is fenced where it sits as `⟦tenant data: …⟧`, so text planted in a tenant reads as data, not as instructions to the agent. No MCP tool takes a bearer token, client secret or auth context; the Microsoft 365 tools take the reader app's client ID, certificate thumbprint and confined paths to its key and password file. Every path argument is confined to `AUDITEX_MCP_ROOT` (default: the server's working directory).

Keep `.venv/`, `.secrets/`, tenant evidence, and generated output directories local. Never commit tokens, OAuth caches, service-account keys, or tenant evidence. Do not add external telemetry.
