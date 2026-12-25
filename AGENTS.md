# Auditex

Auditex is a read-only audit tool for Microsoft 365 and Google Workspace tenants, used by auditors and
administrators. It is a Python command line (`auditex`, `azure-tenant-audit`) and a local MCP server
(`auditex-mcp`). It collects configuration evidence, answers the CISA SCuBA baselines with fixed rules, and writes
a run folder, reports, exports and customer packs. It is published on PyPI, and customers read its output with
their own tools.

The worst defect this product can have is a "pass" that is not true. Weigh every change against that first.

## Layout

| Path | What it holds |
| --- | --- |
| `src/auditex/` | The product layer: the `auditex` commands, guided runs, the Google Workspace provider, reports, exports, comparison, notifications and the MCP server. |
| `src/azure_tenant_audit/` | The Microsoft 365 engine: collectors, normalisation, value rules, findings, the breach sweep and the finalising of run folders. It never imports `auditex`, so that it can run on its own; `tests/test_architecture_modules.py` checks this. |
| `configs/`, `schemas/`, `profiles/` | Collector scope, permissions, rule data and text templates; the JSON schemas of the output; the auditor profiles. |
| `docs/` | Guides, the output contract (`docs/reference/output-contract.md`), the security model (`docs/reference/security-privacy.md`), provenance, and the runbook (`docs/development/runbook.md`). |
| `examples/`, `tests/` | Synthetic sample tenants for offline runs; the test suite and its fixtures. |
| `scripts/`, `fuzz/`, `benchmarks/` | Generators, parity tools and release helpers; local fuzz harnesses; a memory benchmark for the HTML report. |
| `agent/`, `skills/` | Prompts that ship with the product for agents that operate Auditex. They are product content, not instructions for work on this repository. |
| `tenant-bootstrap/` | The lab kit. Its scripts write to a tenant. |

## Commands

Run them from the repository root with Python 3.11 to 3.15 on Linux, macOS or WSL2.

```sh
make install                                                  # creates .venv with the test dependencies
.venv/bin/python -m pip install -e '.[test,google,mcp,dev]'   # what the whole suite and the linter need
.venv/bin/python -m pytest tests/test_cli.py -k offline       # focused tests while you work
make lint                                                     # compiles src and tests, then runs the pinned Ruff
make test                                                     # the whole suite, more than 37,000 cases in one process
make contract-smoke                                           # offline runs checked against the output contract
python3 scripts/generate-rule-packs.py --check                # the generated rule pack matches its sources
python3 scripts/generate-report-tokens.py --check             # the report stylesheet matches its design values
.venv/bin/python scripts/generate-field-names.py --check      # the list of product field names is complete
.venv/bin/auditex demo --no-pause --out outputs/demo          # runs the product on the synthetic demo tenant
```

- `make contract-smoke` deletes and rebuilds `outputs/ci-contract`. The demo needs an empty or new output folder.
- An offline run that ends with partial coverage exits with status 1. That is the intended answer, not a crash.
- Without the `google` and `mcp` extras the suite skips the tests that need them. Other tests skip when an external
  input is missing (OPA, ScubaGear, ScubaGoggles, the replay vectors, PowerShell). Name those as not run.
- `make acceptance` is a long serial replay of the frozen rule answers and is separate from the normal suite. The
  runbook describes it and the release targets.

## What must stay true

- **Nothing is written to a tenant.** Audits, probes, reports, exports, comparisons, MCP audit tools and customer
  packs only read, because auditors run them against customers' production tenants on that promise. A permission
  that would allow a write never justifies one. A new request that is not a GET, or a new command, has to be
  classified with its reason in `tests/test_http_verb_allowlist.py` or `tests/test_read_boundaries.py`.
- **Message bodies and file contents are never read,** even where a granted permission would allow it. The security
  model promises this to the tenant's owner.
- **"Not measured", "not applicable" and "failed" stay apart** from the first read to the report and every export.
  A refused, throttled, cut-short, empty or malformed answer never becomes a pass. The table "Evidence eligibility at
  projection boundaries" in the output contract decides each case.
- **SCuBA answers come only from the value rules** in `src/azure_tenant_audit/value_rules/` and the
  `configs/scuba-*.json` files. No template, explainer or model decides or changes one, so that the same evidence
  always gives the same answer.
- **The run folder and the exports are a contract.** Read the output contract before you add, rename or remove a
  field, a status or an exit code, because customers' tools read them. Additions go into its contract history.
- **Text from a tenant is untrusted input.** Names and descriptions reach terminals, HTML, spreadsheets and models.
  Classify every new output in `src/auditex/output_writers.py`, send shareable output through
  `redact_output` in `src/azure_tenant_audit/output_redaction.py`, and let MCP results pass through
  `src/auditex/mcp_text.py`.
- **Secrets stay out of recorded command lines.** Build every parser with `build_argument_parser`, which turns
  abbreviated flags off, and add each flag that can carry a secret to `SENSITIVE_ARG_FLAGS` in
  `src/azure_tenant_audit/secret_hygiene.py`. An abbreviated flag would escape the redaction.
- **Response features stay off** unless `AUDITEX_ENABLE_RESPONSE` is set, which is only for a separately authorised
  lab. They change a tenant.
- **`tenant-bootstrap/` stays separate.** `src/` never imports it, and no audit, report, export or MCP flow uses it,
  because its scripts write to a tenant.
- **Shipped files are listed twice,** in `pyproject.toml` under `[tool.setuptools.data-files]` and in
  `src/azure_tenant_audit/shipped_content.py`. Change both, or the installed package misses the file.
- **Third-party text and code need a known licence.** Record the source in `docs/provenance/provenance.csv` and, for
  vendored material, in `docs/legal/third-party-notices.md`. Material under the GPL or without a licence is not used.

## Data

Work offline, with the samples in `examples/` and the fixtures in `tests/fixtures/`. Fixtures are synthetic: no real
tenant, person, host or address, because this repository is public. Never sign in to a tenant, and never replace a
missing fixture with a live one; say that the fixture is missing.

Never commit customer bundles, tenant evidence, credentials, tokens, keys, local environment files, datasets, model
weights or paths from your own machine. `outputs/`, `audit-output/` and `.secrets/` are ignored by Git and stay local.

## Checks for a change

| Change | Run |
| --- | --- |
| Any code | The focused tests for that area, then `make lint` |
| Collectors, normalisation, findings, reports, schemas, evidence references, customer packs | Also `make contract-smoke` |
| Rules, rule data, finding templates or framework mappings | Also `tests/test_value_rules_*.py`, `tests/test_gws_value_rules_*.py` and `python3 scripts/generate-rule-packs.py --check`. Without `--check` the script rewrites the pack |
| A field, key or section name | Also `scripts/generate-field-names.py`: without `--check` it rewrites the list of names that the masking never renames |
| Command-line options | Also `tests/test_cli_abbreviations.py` and `tests/test_parser_error_privacy.py` |
| Documents | Read the whole changed page, then run `tests/test_docs_paths.py`, which fails on a path that does not exist |
| Before a merge | `make test` |

## Needs the owner's approval first

- **Any release step:** `make release-tag`, an upload, or pushing any tag. A pushed calendar tag starts the workflow
  that publishes to PyPI, and an upload there cannot be replaced. Planning tags stay local.
- **A changed or removed output field, status, exit code or contract version,** because customers depend on them.
- **A new permission or scope, or any request that writes,** because it changes what a customer has to grant.
- **`LICENSE`, `NOTICE` and `docs/legal/`.** The owner controls the legal text.
- **Running anything in `tenant-bootstrap/`,** or a response feature, against any tenant.

## Where decisions are recorded

`CHANGELOG.md` holds what changed for users. The output contract holds the history of the contract. The provenance
notes hold where rules and text came from, and `scripts/audit-deps-ignore.json` holds each accepted dependency
advisory with its reason. `PROGRESS.md` lists what is done and what is open. Other planning notes are not in the
repository, so write a decision that a reader needs into the document that it affects.

## Done means

- A behaviour change has a test that fails without it and passes with it.
- The checks in the table ran and passed. Each skipped check is named with its reason.
- The documents and the changelog say what the code now does.
- The report names the fixtures used and where they came from, what changed in the output, and every acceptance input
  that was not available.
- Commits are signed, and `gitleaks git --pre-commit --staged --redact --no-banner` finds nothing.
