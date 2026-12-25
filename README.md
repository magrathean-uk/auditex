<p align="center">
  <img src="https://raw.githubusercontent.com/magrathean-uk/auditex/main/.github/icon.png" width="96" height="96" alt="">
</p>

<h1 align="center">Auditex</h1>

<p align="center">A read-only toolkit that collects local audit evidence from cloud office tenants, for auditors and admins.</p>

<p align="center">
  <a href="https://magrathean.uk/solutions/auditex/">Website</a> ·
  <a href="https://github.com/magrathean-uk/auditex/blob/main/docs/index.md">Documentation</a> ·
  <a href="https://pypi.org/project/auditex/">PyPI</a> ·
  <a href="https://magrathean.uk/solutions/auditex/privacy/">Privacy</a>
</p>

- A **Python** command-line tool and local MCP server for Microsoft 365 and Google Workspace tenant audits. It needs Python 3.11, 3.12, 3.13, 3.14 or 3.15, on Linux, macOS or Windows through WSL2. The Exchange Online, Defender and data loss prevention checks of a Microsoft 365 audit also need PowerShell 7 (7.6 or later for module 3.10.0 and newer) and the ExchangeOnlineManagement module 3.8.0 or later on the audit machine; see the [setup guide](https://github.com/magrathean-uk/auditex/blob/main/docs/guides/setup-guide.md).
- Audit runs write nothing to a production tenant and read no message bodies or file contents.
- Evidence stays in a run folder on your own computer, and Auditex sends no telemetry.
- A report is evidence from an automated run, not a certificate, assurance opinion or penetration test. Run it only against a tenant you own or have the owner's written authorisation to audit.

> [!NOTE]
> The final planned feature series has shipped. Auditex stays on PyPI and in this repository, and security reports are still read.

## Documentation

Start with the [documentation index](https://github.com/magrathean-uk/auditex/blob/main/docs/index.md):

- [Install guide](https://github.com/magrathean-uk/auditex/blob/main/docs/guides/install-guide.md): pipx on Linux, macOS and WSL2, first offline run, upgrade and uninstall
- [Product manual](https://github.com/magrathean-uk/auditex/blob/main/docs/guides/product-manual.md) and [commands and capabilities](https://github.com/magrathean-uk/auditex/blob/main/docs/guides/commands-and-capabilities.md)
- [Setup guide](https://github.com/magrathean-uk/auditex/blob/main/docs/guides/setup-guide.md), [reader app permissions](https://github.com/magrathean-uk/auditex/blob/main/docs/guides/reader-app-permissions.md) and [administrator permission guide](https://github.com/magrathean-uk/auditex/blob/main/docs/guides/admin-permission-guide.md)
- [Security and privacy model](https://github.com/magrathean-uk/auditex/blob/main/docs/reference/security-privacy.md) and [output contract](https://github.com/magrathean-uk/auditex/blob/main/docs/reference/output-contract.md)
- [Customer handoff guide](https://github.com/magrathean-uk/auditex/blob/main/docs/guides/customer-handoff-guide.md) and [troubleshooting](https://github.com/magrathean-uk/auditex/blob/main/docs/guides/troubleshooting.md)
- [Release verification](https://github.com/magrathean-uk/auditex/blob/main/docs/development/release-verification.md) and the [runbook](https://github.com/magrathean-uk/auditex/blob/main/docs/development/runbook.md)

### Getting started

Install from PyPI with [pipx](https://pipx.pypa.io/):

```bash
pipx install auditex
auditex --version
auditex doctor
```

`auditex doctor` shows `Core ready: yes` on a working install; `Exchange ready: yes` shows that PowerShell 7 and the Exchange module are there too. Optional extras add Google Workspace audits (`google`), the local MCP server (`mcp`) and the local model summary (`local-answer`). To add extras over an existing install, list every extra you want to keep:

```bash
pipx install --force "auditex[google,mcp]"
```

First report with no access grant: `auditex demo --no-pause`, then `auditex report verify-pack outputs/demo/customer-pack`. The [install guide](https://github.com/magrathean-uk/auditex/blob/main/docs/guides/install-guide.md#first-report-in-five-commands) shows the whole route. Upgrade with `pipx upgrade auditex`. To check release files, run `auditex verify <folder>`.

Guided operator flow:

```bash
auditex guided-run
auditex guided-run --flow app-audit
```

The guided flow audits as the reader app and creates nothing in the tenant.

### Install from source (contributors)

```bash
git clone https://github.com/magrathean-uk/auditex.git
cd auditex
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[test]'
auditex doctor --json
```

Run the repository checks with `make lint`, `make test` and `make contract-smoke`. The [runbook](https://github.com/magrathean-uk/auditex/blob/main/docs/development/runbook.md) has the full check matrix.

## Features

- Microsoft 365 collection through the `auditex` and `azure-tenant-audit` commands, as a reader app that signs in with a certificate; Google Workspace collection through the optional `google` extra.
- Guided setup and audit flows, capability probes, diagnostics and offline fixtures.
- Reports, CSV and JSON exports, comparison and drift gates, and customer handoff packs with checksums.
- Rule-only answers to the CISA SCuBA baselines. Evidence that could not be read never counts as a pass.
- Offline import and control-by-control review of Maester, ScubaGear and Monkey365 assessments.
- A read-only privilege graph from users, groups and applications to tier-0 control, with evidence per hop.
- A breach sweep for signs that a tenant was already compromised: `auditex run --collector-preset breach-sweep` for Microsoft 365 and `auditex google run --collector-preset breach-sweep` for Google Workspace. Each signal reads found, clear, partial or not assessed, and only for the period the logs still cover. See the [breach sweep guide](https://github.com/magrathean-uk/auditex/blob/main/docs/guides/breach-sweep.md).
- Detection coverage and the tenant's public footprint, including MTA-STS and TLS-RPT.
- Mapping of findings to CIS, CISA SCuBA, Secure Score, Zero Trust, the Microsoft cloud security benchmark and the NCSC Cyber Essentials requirements. A mapping shows which control a finding relates to; it is not an assessment against that framework. See [framework mappings](https://github.com/magrathean-uk/auditex/blob/main/docs/reference/framework-mappings.md).
- `auditex demo`, a guided walkthrough on a fictional company, and `auditex report explorer`, an interactive HTML view of any run.
- `auditex verify`, which checks release files against `SHA256SUMS`, the SBOM, the signed release tag and PyPI provenance.
- A local MCP server (`auditex-mcp`) that keeps the same read-only boundary and fences every tenant string it returns as data.
- An optional plain-language answer from a local model, which downloads one pinned model file on first use and then runs offline.

The full list and the main commands are in [commands and capabilities](https://github.com/magrathean-uk/auditex/blob/main/docs/guides/commands-and-capabilities.md).

## Security

Report vulnerabilities privately as described in [SECURITY.md](https://github.com/magrathean-uk/auditex/blob/main/.github/SECURITY.md).

## Licence

Apache License 2.0, which provides Auditex "as is", without warranties. See [LICENSE](https://github.com/magrathean-uk/auditex/blob/main/LICENSE), [NOTICE](https://github.com/magrathean-uk/auditex/blob/main/NOTICE) and the [third-party notices](https://github.com/magrathean-uk/auditex/blob/main/docs/legal/third-party-notices.md). Trademark information is in [docs/legal/trademarks.md](https://github.com/magrathean-uk/auditex/blob/main/docs/legal/trademarks.md).

Auditex is independent. It is not affiliated with, endorsed by or supported by Microsoft, Google, CISA, the NCSC, IASME or the Center for Internet Security. Their names are used only to say what Auditex reads or maps to.

## Credits

Contributions are described in [CONTRIBUTING](https://github.com/magrathean-uk/auditex/blob/main/.github/CONTRIBUTING.md).

The retired model training ran on the Isambard-AI and JUPITER supercomputers, and the fuzzing campaign and the adversarial test loops on Isambard-AI. We acknowledge the use of resources provided by the Isambard-AI National AI Research Resource (AIRR) (McIntosh-Smith, Alam and Woods, 2024, arXiv:2410.11199), operated by the University of Bristol and funded by the UK Government's Department for Science, Innovation and Technology through UK Research and Innovation and the Science and Technology Facilities Council [ST/AIRR/I-A-I/1023]. Neither body has reviewed or endorsed Auditex.
