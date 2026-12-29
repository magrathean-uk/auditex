# Third-party notices

The required attribution for the vendored Microsoft Skills material is in
[NOTICE](../../NOTICE). This page records the fuller inventory: every third-party
component that remains in or is declared by this repository.

## Vendored component

### Microsoft Skills

- Location: `tenant-bootstrap/vendor/microsoft-skills/`
- Upstream: `microsoft/skills`
- License: MIT, and Apache License 2.0 for the part that comes from Anthropic (see "Anthropic mcp-builder" below)
- Status: curated vendored subset retained, in the public repository but not in the wheel or the source package
- Notice: the upstream MIT license is copied at `tenant-bootstrap/vendor/microsoft-skills/LICENSE`.
- Retained scope: 10 selected `SKILL.md` files plus required reference files, catalog, and manifest. The full upstream repository is not included.
- Modifications: MAGRATHEAN UK LTD modified three retained files, and each carries a comment marking the change. `tenant-bootstrap/vendor/microsoft-skills/skills/mcp-builder/scripts/requirements.txt` raises the declared versions to `anthropic>=2.25.0,<3` and `mcp>=2.4.1,<3` (upstream: `anthropic>=0.39.0`, `mcp>=1.1.0`). `tenant-bootstrap/vendor/microsoft-skills/skills/mcp-builder/scripts/connections.py` is ported to version 2 of the MCP SDK and returns tool results as plain data. `tenant-bootstrap/vendor/microsoft-skills/skills/mcp-builder/scripts/evaluation.py` has one blank line less among its imports and passes `strict=False` to a `zip` call. Every other retained upstream file matches commit `a50fc3f32c922763fef923d8ce4623fd5badbf73`, which keeps the skills under `.github/` and `LICENSE` at its root.

### Anthropic mcp-builder

- Location: `tenant-bootstrap/vendor/microsoft-skills/skills/mcp-builder/`
- Origin: the skill `mcp-builder` of `anthropics/skills`, commit `ef740771`; copied into `microsoft/skills` in January 2026 and extended there
- License: Apache License 2.0, Anthropic, PBC
- Notice: the licence text that the folder had when Microsoft took it over is copied at `tenant-bootstrap/vendor/microsoft-skills/skills/mcp-builder/LICENSE.txt`. The upstream copy at the vendored commit no longer has it.
- Taken over unchanged by Microsoft: `evaluation.md`, `connections.py`, `evaluation.py`, `example_evaluation.xml`, `requirements.txt`. The changes of MAGRATHEAN UK LTD to three of them are listed above.
- Extended by Microsoft: `SKILL.md`, `mcp_best_practices.md`, `node_mcp_server.md`, `python_mcp_server.md`.
- Not from Anthropic: `microsoft_mcp_patterns.md`.

## Bundled run-explorer assets

These ship inside the Python package under `src/auditex/explorer_assets/` and are embedded
in every page that `auditex report explorer` writes.

### Lucide icons

- Location: SVG path data in `src/auditex/explorer_assets/explorer.js` (24 icons, some simplified)
- Upstream: `lucide-icons/lucide`
- License: ISC; icons derived from Feather are MIT (Copyright (c) 2013-present Cole Bemis)
- Notice: the upstream licence is copied at `src/auditex/explorer_assets/LICENSE-lucide.txt`,
  and the ISC and MIT notices are reproduced in the script header, so every generated page
  carries them.

## Third-party text and data in `configs/`

These ship in the wheel and the source package.

### CISA SCuBA baselines and ScubaGear

- Location: `configs/scuba-policy-sections.json` (baseline excerpts for 102 policies), `configs/explainer-baselines.json` and `configs/explainer-template.json` (requirements, criticalities and instructions), `configs/risky-delegated-permissions.json` and `configs/risky-application-permissions.json` (permission ids and risk levels)
- Upstream: `cisagov/ScubaGear`, commit `2446ad723b7f55031cc02c8aca244d731d468cba`
- License: CC0 1.0 Universal. Portions of the baseline text were adapted by CISA from Microsoft documentation under Creative Commons Attribution 4.0 International; credit Microsoft and CISA and keep this notice when you redistribute those files.
- Changes: extraction and reformatting, listed in [explainer baselines](../provenance/explainer-baselines.md).
- CISA provides the baselines "as is" and does not endorse any commercial product or service, including Auditex.

### CISA SCuBA baselines for Google Workspace (ScubaGoggles)

- Location: `configs/scuba-gws-policy-sections.json` (texts of 138 policies), `configs/explainer-gws-template.json` (the same texts in the fix guide), `configs/scuba-gws-value-rules.json` and `configs/scuba-gws-rules-*.json` (policy ids; the rules are Auditex's own). In the public repository but not in the wheel: `tests/fixtures/gws-baselines/scubagoggles/baselines/gemini.md` and `sites.md`, unchanged
- Upstream: `cisagov/ScubaGoggles` v1.1.0, commit `08a08ce145178582284d81ab1f3625987f3ad66b`
- License: CC0 1.0 Universal
- Changes: the policy texts were extracted and reformatted. `configs/scuba-gws-policy-sections.json` records the SHA-256 of each source file.
- CISA does not endorse any commercial product or service, including Auditex.

### Framework identifiers

- Location: `configs/framework-catalog.json`, `configs/control-mappings.json`, `configs/finding-templates.json`
- Content: control and recommendation numbers with titles written by Auditex, for CIS Microsoft 365 Foundations Benchmark v7.0.0 and v8.0.0, the CISA SCuBA baselines, Microsoft Secure Score, the Microsoft cloud security benchmark and Zero Trust; and headings of the NCSC Cyber Essentials: Requirements for IT Infrastructure v3.3 (Crown copyright; contains public sector information licensed under the [Open Government Licence v3.0](https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/)).
- No benchmark or standard text is copied. The mappings are Auditex's own and have not been authorised, sponsored or otherwise approved by CIS or by any other framework owner. CIS Benchmarks are published by the Center for Internet Security under its own terms; get the Benchmark itself from CIS.

## Models downloaded on request (not distributed)

Auditex contains no language model and does not redistribute one. `auditex explain` downloads the file the user chooses from Hugging Face, at a pinned revision, under that model's own licence.

| `--model` | Repository | Model by | Licence (read 21 November 2026; `eurollm` and `ministral3b` 29 November 2026) |
| --- | --- | --- | --- |
| `qwen` | `unsloth/Qwen3.5-9B-GGUF` (conversion by Unsloth of `Qwen/Qwen3.5-9B`) | Alibaba Cloud | Apache-2.0 |
| `mistral` | `mistralai/Ministral-3-8B-Instruct-2512-GGUF` | Mistral AI | Apache-2.0 |
| `gemma` | `google/gemma-4-E4B-it-qat-q4_0-gguf` | Google | Apache-2.0 |
| `small` | `unsloth/Qwen3.5-4B-GGUF` (conversion by Unsloth of `Qwen/Qwen3.5-4B`) | Alibaba Cloud | Apache-2.0 |
| `eurollm` | `mradermacher/EuroLLM-9B-Instruct-2512-GGUF` (conversion by mradermacher of `utter-project/EuroLLM-9B-Instruct-2512`) | the EuroLLM project (`utter-project`) | Apache-2.0 |
| `ministral3b` | `mistralai/Ministral-3-3B-Instruct-2512-GGUF` | Mistral AI | Apache-2.0 |

## Vendored test fixtures

These are used only by the test suite. They are in the public repository but not in the wheel. The
two schemas live under `tests/schemas/` and are kept byte for byte as published, so the exports are
validated against the official text. `tests/schemas/README.md` records the source URL, retrieval date
and SHA-256 of each schema file.

### OSCAL Assessment Results JSON Schema

- Location: `tests/schemas/oscal_assessment-results_schema-1.1.2.json` (renamed to carry the version)
- Upstream: NIST OSCAL 1.1.2 release, `oscal_assessment-results_schema.json`
- License: public domain as a work of the United States government, dedicated worldwide under CC0 1.0 Universal
- Notice: NIST asks to be acknowledged as the source; the licence is copied at `tests/schemas/LICENSE-OSCAL.md`. The file is in the public repository but not in the wheel.

### SARIF 2.1.0 JSON Schema

- Location: `tests/schemas/sarif-schema-2.1.0.json`
- Upstream: OASIS SARIF Technical Committee, SARIF Version 2.1.0 Errata 01
- License: governed by the OASIS Intellectual Property Rights Policy (RF on RAND Terms mode); the file carries no licence text of its own
- Notice: the OASIS copyright notice and Notices section that must accompany copies are reproduced word for word at `tests/schemas/LICENSE-SARIF.md`. The file is used unmodified as a test fixture, in the public repository but not in the wheel.

### PyPI provenance of `requests` 2.34.2

- Location: `tests/fixtures/pypi-provenance/` (compressed, unchanged)
- Upstream: PyPI integrity API, PEP 740 provenance of a release of `psf/requests` (Apache-2.0)
- Notice: a public Sigstore signing record, used only to test `auditex verify` against a genuine signature. In the public repository but not in the wheel.

## Declared Python dependencies

These dependencies are declared in `pyproject.toml`. They are not vendored in this source package.

| Package | Declared use | License recorded | Notice handling |
| --- | --- | --- | --- |
| `requests` | HTTP transport for Microsoft Graph and related endpoints | Apache-2.0 | Keep license notice when redistributing the package or bundled wheels. |
| `msal` | Microsoft identity token acquisition | MIT | Keep copyright and MIT notice when redistributing the package or bundled wheels. |
| `cryptography` | Loads the reader app's certificate and key for Microsoft 365 sign-in | Apache-2.0 OR BSD-3-Clause | Keep the licence notice of the chosen licence when redistributing the package or bundled wheels. |
| `mcp` | Optional MCP server integration | MIT | Keep copyright and MIT notice when redistributing the optional dependency or bundled wheels. |
| `google-auth` | Optional `google` group: Google Workspace authentication | Apache-2.0 | Keep license notice when redistributing the optional dependency or bundled wheels. |
| `google-auth-oauthlib` | Optional `google` group: OAuth flow for Google Workspace | Apache-2.0 | Keep license notice when redistributing the optional dependency or bundled wheels. |
| `google-api-python-client` | Optional `google` group: Google Workspace API client | Apache-2.0 | Keep license notice when redistributing the optional dependency or bundled wheels. |
| `llama-cpp-python` | Optional `local-answer` group: runs the downloaded model on the same computer; builds llama.cpp from source at install | MIT (llama.cpp: MIT) | Keep copyright and MIT notice when redistributing the optional dependency or bundled wheels. |
| `jsonschema` | Optional `test` group: validates the SARIF and OSCAL exports against the official schemas in tests | MIT | Development and test use only; not needed to run Auditex. |
| `pytest` | Optional `test` group: runs the test suite | MIT | Development and test use only; not needed to run Auditex. |
| `setuptools` | Optional `test` group, pinned: the one builder `make dist` and `make release-archive` use; also the build backend | MIT | Build use only; not needed to run Auditex. |
| `ruff`, `pip-audit`, `twine` | Optional `dev` group: lint, dependency audit and metadata check | MIT (`ruff`), Apache-2.0 (`pip-audit`, `twine`) | Development use only; never a runtime dependency. |

The licences recorded are those stated in PyPI metadata for the minimum declared
versions: `requests` 2.34.2, `msal` 1.39.0, `cryptography` 42.0.0, `mcp` 2.4.0, `google-auth` 2.58.1,
`google-auth-oauthlib` 1.4.1 and `google-api-python-client` 2.200.0. Check the exact
versions actually distributed.

From 2.7.0 every release carries a CycloneDX SBOM per artefact (`make dist` writes it) that lists each declared
dependency with its version range and the extra it belongs to; see
[release verification](../development/release-verification.md#4-read-the-sbom).

`auditex verify` uses the `pypi-attestations` package (Apache-2.0) for the full Sigstore check when the user has
installed it. Auditex does not declare, install or redistribute it.

## Research references

Projects consulted only for ideas are recorded, with their licences and our review, in
[docs/provenance](../provenance/provenance.md). No code, templates or text from them is kept
in the product.

