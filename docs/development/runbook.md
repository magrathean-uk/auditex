# Auditex runbook

Use this runbook for local setup, authorized audits, and development checks. To install Auditex as a customer (from PyPI with pipx), follow the [install guide](../guides/install-guide.md); this runbook covers the source checkout. For access planning, start with the [setup guide](../guides/setup-guide.md). For the full workflow, use the [product manual](../guides/product-manual.md).

## Install and inspect

Use Python 3.11, 3.12, 3.13, 3.14 or 3.15 from the repository root:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
auditex doctor --json
auditex --help
```

`make install` does the same in `.venv` (or the folder named by `VENV=`), creating it when missing, and never installs into a system Python. It installs the `test` extra too (pytest, jsonschema and the pinned setuptools that `make dist` and `make release-archive` build with), so a fresh `make test` has what the export-schema tests need. Google Workspace needs `python -m pip install -e '.[google]'`; MCP needs `python -m pip install -e '.[mcp]'`. `auditex setup` installs local tools in a source checkout; in an installed wheel or sdist it prints the manual steps instead, since the Python it runs in is already set up. Its `--mcp`, `--exchange`, and `--pwsh` options install optional tooling, so use them only for the intended scope.

## Plan access and probe

```bash
auditex setup-guide m365 --auditor-profile global-reader --collector-preset full --format md
auditex setup-guide google --collector-preset everything --format md
```

Review the generated plan with the tenant administrator. Scope names may carry broader rights than the read calls Auditex makes; check scope risk before granting access. Keep app credentials, service-account files, and token caches in an ignored local location such as `.secrets/`.

Microsoft 365 is audited as the reader app with a certificate; its setup is in [Reader app permissions](../guides/reader-app-permissions.md). Probe it first:

```bash
auditex probe live --tenant-name CONTOSO --tenant-id contoso.onmicrosoft.com --mode app --collector-preset full \
  --client-id <app-id> --certificate-path ~/audit-keys/auditex-reader.pem --certificate-thumbprint <sha1-thumbprint>
```

Review the probe's `live-readiness.json` and `audit-plan.json` before collection. Missing scopes, roles, licenses, services, local tools, tenant policy, runtime errors, and unverified surfaces are separate blockers.

## Run an audit

```bash
auditex run --tenant-name CONTOSO --tenant-id contoso.onmicrosoft.com --auditor-profile global-reader --collector-preset full \
  --plane full --client-id <app-id> --certificate-path ~/audit-keys/auditex-reader.pem --certificate-thumbprint <sha1-thumbprint> --out outputs/live
```

`auditex guided-run` provides the interactive route: `--flow app-audit` (the default for `--flow auto`) audits as the reader app with its certificate. It creates nothing in the tenant; the app is set up by the tenant administrator. It reads the selection of the `global-reader` profile; add `--collector-preset full` to read all that the plan for `full` grants.

Google Workspace commands and credential choices are in the [product manual](../guides/product-manual.md#google-workspace-audit-flow). Rerun a probe after changing roles or scopes.

## Offline fixtures

`auditex demo` is the guided walkthrough for demonstrations and recordings. It replays the synthetic demo tenant into `outputs/demo` under the current folder, which must be empty or absent (to run it again, remove the folder or pass another `--out`), pauses between steps unless `--no-pause` is given, and writes `outputs/demo/explorer.html`. `--sample` replays another offline fixture instead.

```bash
auditex run --offline --sample examples/sample_audit_bundle/sample_result.json --tenant-name demo --run-name sample --out outputs/offline
auditex run --offline --sample examples/sample_audit_bundle/known_bad_result.json --tenant-name demo --run-name known-bad --out outputs/offline-known-bad
auditex google run --offline --sample examples/google_workspace_sample.json --domain example.com --tenant-name demo --out outputs/google
```

These exercise sample processing and do not demonstrate live tenant access or completeness.

Each offline replay needs a fresh run directory. After a successful, failed or interrupted replay, use a different
`--run-name` or `--out` to replay the sample again. The existing directory stays available for review.

## Review and hand off

```bash
auditex report handoff <run-dir> --format md
auditex report api-calls <run-dir> --format md
auditex report permissions <run-dir> --format md
auditex report proof-table <run-dir> --format md
auditex report customer-pack <run-dir> --output-dir customer-pack
auditex report verify-pack customer-pack
auditex report explorer <run-dir>
auditex report explorer <run-dir> --compare <previous-run-dir> --output explorer.html
```

`report explorer` writes one self-contained HTML page (default `<run-dir>/reports/explorer.html`) with seven views: Overview (findings by severity, risk score, conclusion, fix-first list; the evidence behind the figures is folded), Findings (search, filters, paging, the evidence record behind each finding), Attack paths (hops, ATT&CK techniques, the break-it change), Detection, Baselines (framework controls and the Secure Score reconciliation), Access (data-handling assertions and every collector's status, reason and read permissions), and Before / after. Collectors that did not run or were blocked show as Not verified, never as pass or fail. `--compare` (repeatable) embeds earlier runs of the same tenant: the header switches between runs and Before / after compares the oldest with the newest by recorded creation time (runs without a creation time that has a time zone keep the order given, and the page says the order is not chronological). It names both runs, their dates and bundle checks, and uses the comparison rules of `auditex compare`: a finding the later run could not reassess is not shown as resolved. Runs of different tenants or platforms are refused. The page makes no network requests, carries a Content-Security-Policy that pins its one inline script by hash, and is byte-identical for the same input runs, so it can be checksummed. It contains tenant evidence: share it only like the run itself. `auditex demo` writes the explorer with both the original and the after-fixes run.

Use a fresh pack directory and review it for confidential information before sharing through the customer's approved channel. Integrity verification does not establish audit completeness or permission to disclose. Follow the [customer handoff guide](../guides/customer-handoff-guide.md), including expired accepted-risk checks.

```bash
auditex compare --run-dir run-a --run-dir run-b
auditex gate-drift --baseline run-a --current run-b --fail-on high
auditex export list
auditex notify send <run-dir> --sink teams
```

Comparison suppresses selected volatile timestamp changes by default; `--classic` retains them. `gate` and `gate-drift` fail closed: a missing, empty or invalid run, a contract that does not validate when recomputed, or partial coverage exits non-zero unless `--allow-partial` is given (see the product manual). `--expect-manifest-sha256` (`<run-dir>=<digest>` per run for `gate-drift` and `compare`) pins each run to the SHA-256 of its `bundle-hashes.json` taken when it was written; see the output contract, "Expected manifest digest". Notifications are previews unless `--execute` is supplied. Sending is an external action that needs an authorized destination and reviewed content.

## Development and release checks

Install the test dependencies for development: `python -m pip install -e '.[test]'` (pytest, and jsonschema, which the SARIF and OSCAL export tests use to validate against the official schemas in `tests/schemas/`).

The test-only environment skips SDK-dependent cases; run `python -m pytest -ra` to report the reasons. For the complete normal suite, use a separate environment with `python -m pip install -e '.[test,google,mcp]'` and run `python -m pytest -ra`. Confirm the Google client error cases and `tests/test_mcp_run_not_found.py` run. The tests of `auditex verify` against the real Sigstore library also need `python -m pip install -r tests/requirements-verify.txt`; they skip without it. External acceptance inputs remain separate.

| Check | What it exercises |
| --- | --- |
| `make lint` | Compiles Python under `src` and `tests`, then runs `ruff check .` with the rule set and target version in `pyproject.toml` (the same as the pre-commit hook) and fails on any finding. It does not check formatting or types. It needs the Ruff version pinned in the `dev` extra, found in `.venv` (`python -m pip install -e '.[dev]'`), the `make audit-deps` tool environment or on `PATH`, and stops with a message when Ruff is missing, at another version, or pinned differently from the hook. |
| `make test` | Runs pytest with the interpreter selected by `scripts/select-python.sh`. |
| `make contract-smoke` | Deletes and recreates `outputs/ci-contract`, validates an offline bundle and its evidence index, and replays a generated sample with one blocked read and one cut list, which must come out partial (exit status 1). Last it compares the reports, findings, summaries and the assessment of every run with the digests in `tests/fixtures/contract-smoke-digests.json` and names each file that differs. When the output change is intended, record it with `python3 scripts/compare-run-outputs.py --write tests/fixtures/contract-smoke-digests.json outputs/ci-contract` and commit the file with the change. |
| `./scripts/oss-taint-scan.sh` | Checks forbidden research/derived paths and taint markers. Exits 1 on a finding and 2 when it could not list or read the files. |
| `python3 scripts/generate-rule-packs.py --check` | Fails when `configs/rule-packs.json` differs from the packs generated from the rule templates and mappings; without `--check` it rewrites the file. |
| `python3 scripts/generate-report-tokens.py --check` | Fails when `src/auditex/report_assets/magra-v1.css` differs from the CSS derived from `magra-v1.json` (the one store of report and explorer design values, pinned to a magra-v1 source digest); prints the derived file's SHA-256. Without `--check` it rewrites the CSS. |
| `python3 scripts/generate-field-names.py --check` | Fails when `src/azure_tenant_audit/product_field_names.py` differs from the names in `schemas/`, `configs/` and `src/`, and names the differences; without `--check` it rewrites the list. The shareable redaction never renames a mapping key with one of these names. |
| `gitleaks dir .` | Secret scan of the working tree. `.gitleaks.toml` skips the git-ignored local and generated directories (`.venv`, `.secrets`, `outputs` and similar). |
| `make release-archive` | Builds a wheel from `git archive HEAD` with no build isolation and no index, rejects `build/` and `egg-info` entries, and runs `scripts/check-archive-wheel.py` against the archived source. |
| `make dist` | Builds the sdist and wheel from `git archive HEAD` in a temporary folder and copies them to `dist/`. When `SOURCE_DATE_EPOCH` is unset it uses the commit time of `HEAD`, and it normalises the sdist (gzip header time, member times, owner, group, mode, order) and the file modes of the tree the wheel is built from, so with the pinned toolchain (the `setuptools` pin in the `test` extra, which it checks) the wheel and sdist bytes depend only on the commit, not on the builder's umask or platform. It then writes a CycloneDX 1.6 SBOM per artefact (`<artefact>.cdx.json`, from `scripts/generate-release-sbom.py`: the artefact's SHA-256, the source commit and every declared dependency range) and `SHA256SUMS` over the wheel, the sdist and both SBOMs. Earlier `auditex-*` wheels, sdists, SBOMs and `SHA256SUMS` in the output folder are removed first; `DIST_DIR=` names another folder. |
| `make audit-deps` | Resolves the base install and every extra declared in `pyproject.toml` (read from it, `local-answer` included) with `uv` for the running interpreter and platform (metadata only, no source builds) and audits the result. Needs `uv`. A pin PyPI ships only as a source archive (`llama-cpp-python`, listed in `AUDIT_DEPS_SOURCE_ONLY`) has just its metadata prepared from the sdist, which compiles nothing; every other package must resolve from a wheel. |
| `bash scripts/release-smoke.sh dist <work-dir>` | Wheel and sdist smoke: needs exactly one wheel and one sdist in `dist/`, both of the `pyproject.toml` version, and installs them into isolated environments for base, Google and MCP checks. Installed commands run from an empty folder, never the checkout, and it checks that resources come only from the installed package, that `auditex doctor` reports core ready, that `auditex setup` succeeds and that `auditex demo` runs. |
| `make dist-check` | Runs `make dist`, then `twine check --strict` on the wheel and sdist, so the metadata and the README render as PyPI will show them. Twine is in the `dev` extra; `make audit-deps` installs it into its tool environment, or name one with `TWINE=`. Nothing is uploaded. |
| `make repro-check` (`.venv/bin/python scripts/check-reproducible-build.py`) | Builds the current commit twice through plain `make dist`, each in a fresh clone and the second under umask 077, and requires byte-identical wheels, sdists, SBOMs and `SHA256SUMS`, each `SHA256SUMS` matching its folder; it exits non-zero and names the file that differs. `--expect-sums dist/SHA256SUMS` also requires both builds to equal that folder (the `publish` workflow uses it). |
| `make release-tag` | Runs `make dist`, then creates the signed, annotated release tag (the calendar version `YYYY.M.N`, no `v`) at `HEAD` with the release files' `SHA256SUMS` lines in its message (`scripts/release-tag.py create`). Refuses a dirty tree, an existing tag, or a `dist/` that is incomplete, inconsistent or not built from `HEAD`. Then checks the new tag as `auditex verify` does and deletes it when the Auditex release key did not sign it. Pushes nothing. |
| `make release-check` | Refuses to start while tracked files have uncommitted changes (the checks run on the working tree, the archive and dist builds package `HEAD`). Then runs `lint`, `test`, `acceptance`, `contract-smoke`, `release-archive`, `repro-check`, the rule-pack and report-token drift checks, the taint scan and the gitleaks scan in that order and stops at the first failure. Needs `gitleaks` on `PATH`. |

`.pre-commit-config.yaml` runs Ruff, the trailing-whitespace and final-newline checks, a staged-file gitleaks scan and the generic file checks on every commit once the hook is installed with `pre-commit install`. The typos, shellcheck and shfmt hooks stay manual: run one with `pre-commit run --hook-stage manual <hook-id> --all-files`. Use focused tests for changed behavior. Contract changes need contract smoke. See [CONTRIBUTING.md](../../.github/CONTRIBUTING.md) for contribution scope and check reporting.

There is no hosted CI for changes; checks run locally, and the only hosted release job is the `publish` workflow (see Publication). Before tagging a release, install the Google and MCP extras and `tests/requirements-verify.txt`, run `make release-check` (it includes the acceptance replays and the reproducible-build check), run `make dist` to build the wheel and source distribution, then `make audit-deps`, `make dist-check`, `.venv/bin/python scripts/check-reproducible-build.py` again only after a toolchain change (the `.venv` interpreter, because `make dist` checks the pinned setuptools in the interpreter it runs with) and `bash scripts/release-smoke.sh dist "$TMPDIR/auditex-release-smoke"`, which creates isolated environments for base, Google, and MCP package checks. Then run the `cleanroom` workflow on the release commit (`gh workflow run cleanroom.yml --ref main`) and wait until it is green: it follows the README and the install guide on Linux and macOS with Python 3.11 and 3.15, the two ends of the supported range, which `make release-check` with its single interpreter does not. Create the tag with `make release-tag` on the release commit (clean tree, on `main`): it runs `make dist` and makes the signed, annotated release tag whose message carries the `SHA256SUMS` lines of the wheel, the sdist and both SBOMs, after checking that `dist/` holds exactly those files, built from `HEAD`. That signed list is what `auditex verify` and the `publish` workflow check the files against, so never tag a release by hand. It signs with your git SSH signing key, deletes the tag again when that is not the Auditex release key, and pushes nothing; push with `git push origin YYYY.M.N`. Auditex uses calendar versions from 2026.12.0: `YYYY.M.N`, the year, the month without a leading zero and the release number within that month from 0. The release tag is the packaged version itself with no `v` prefix; it is the `version` in `pyproject.toml` and is listed with its date in [CHANGELOG.md](../../CHANGELOG.md). Releases up to 2.7.1 were tagged `vX.Y.Z`; those tags stay as history and are never moved or deleted, and `auditex verify` still checks them. Update the changelog for every release, and bump `CONTRACT_VERSION` in `src/azure_tenant_audit/contracts.py` and the date in the [output contract](../reference/output-contract.md) when the bundle shape changes. The installed MCP check starts the packaged server over stdio, compares the tools and their read-only annotations with the registry and reads two pages of the offline rules inventory. Test the next major SDK separately before raising the version cap.

Record the clean commit and keep a copy of the reviewed `dist/SHA256SUMS` outside the build directory before preparing an authorised tag. Before pushing, compare all four rebuilt hashes with that copy and confirm the tag points to the reviewed commit. Stop on any difference. Record missing acceptance inputs as unverified. After publication, download both distributions afresh from PyPI and check them against the signed list as described in [release verification](release-verification.md).

### Installed guides and rule data

Keep the operator guides and output contract in the wheel so readers can use the documentation for their installed
version offline. Both shipped-file manifests list these resources and their paths.

Build the installed rule, baseline and collection data from the reviewed files without compacting them. The replay
fixtures pin those bytes. Revisit a separate distribution or a compact build representation when there is a documented
download or storage budget that requires it.

### Acceptance replays

`make acceptance` runs the Microsoft 365 replay kit and the rule contract checks, then runs the explainer acceptance jobs from `tests/explainer_checks/README.md` serially. `make value-rule-acceptance` runs the rule checks on their own. `make test` deselects both acceptance markers through `pytest.ini`. Run the full acceptance target at each milestone close; `make release-check` runs it at the release gate.

The default `auditex-m365-replay-kit-v1` uses frozen fixture answers for all 102 policies and 1,090 cells, including all 128 retained A2 citation overrides. It also tests 24 new synthetic Microsoft 365 exports against verdicts generated by ScubaGear at `2446ad723b7f55031cc02c8aca244d731d468cba` with OPA 1.20.2. The oracle clock is fixed by the versioned spec. An absent oracle row requires Auditex to withhold its verdict. Disagreements must match the pinned divergence table. The fixture stage and sample sets overlap, so their combined replay count includes repeated cases. The replacement corpus has its own manifest and hashes.

The default builds a temporary copy from the checkout. To save, verify or replay a specific copy, use the following commands with the project Python. The build destination must be a new directory.

```sh
.venv/bin/python scripts/value_rule_replay_kit.py build /path/to/replay-kit-v1
.venv/bin/python scripts/value_rule_replay_kit.py verify /path/to/replay-kit-v1
AUDITEX_REPLAY_KIT=/path/to/replay-kit-v1 make acceptance
```

The verifier checks the supplied manifest and every payload against `tests/fixtures/value-rules/replay-kit-v1.json` in the checkout. Ordinary replay is offline and uses the saved oracle labels. To independently regenerate them, use a clean checkout of the pinned ScubaGear revision and the pinned OPA binary. Compare the resulting archive byte for byte with `tests/fixtures/value-rules/scubagear-oracle-v1.jsonl.xz`.

```sh
.venv/bin/python scripts/value_rule_replay_kit.py freeze-oracle /path/to/new-oracle.jsonl.xz \
  --opa /path/to/opa --scubagear /path/to/scubagear
```

The v1 archive predates the entry for `Get-M365UnifiedTenantSettings` in the Teams command list. Only `freeze-oracle` rebuilds that older list before running OPA. New synthetic exports keep the command when the settings were read.

The v1 archive also predates the canonical role table of the generator. Its inputs list other administrator roles, miss some of the eight highly privileged ones and carry a wrong Application Administrator id. Only the archive's inputs are still built that way. Every other parity tenant for Microsoft 365 defines all eight roles under their published ids, unless a boundary draw changes that section. The breach corpus is separate and defines only a few roles.

An archived v3.9.1 replay kit can still be selected by setting `AUDITEX_TEST_VALUE_RULE_VECTORS_V391` to its `vectors.jsonl` path. The archived replay reads its two companions from the same directory and checks all three against their original SHA-256 pins.

| File | sha256 |
| --- | --- |
| `vectors.jsonl` | `e49528fbaa1371eb231f38482ca63699456a3dfede1228d07279009542bda232` |
| `a2-vectors.jsonl` | `0351259550c0a87d27d65cfac8f98b8547334cbd1d94321af244ad06b622ac0b` |
| `a2-label-overrides.jsonl` | `74639d1775267bb7d8e3d7cdf777b5eac4449e636ec383c16e21f79b3d8e1fa1` |

The vectors file includes the D113 relabelling for AAD 7.4 to 7.9; the original v3.9.1 source hash remains recorded in the sample manifest.

### Publication

A release is a signed, annotated `YYYY.M.N` tag on a commit on `main`, the wheel and sdist from `make dist` on PyPI under the name `auditex`, and a GitHub Release of the same name. PyPI is the package channel. After pushing the tag, create the GitHub Release from it with the four release files and `SHA256SUMS` from `dist/` attached: `gh release create YYYY.M.N --verify-tag --title YYYY.M.N --notes-file NOTES dist/auditex-* dist/SHA256SUMS`, with short notes taken from the changelog. The `publish` workflow never creates or changes it. After the release, record the reason texts it wrote, so that a later rewording cannot make its saved assessments unreadable: `AUDITEX_RECORD_RELEASE=YYYY.M.N pytest tests/test_value_rules_contract.py -k can_be_recorded`. Customers install with `pipx install auditex` (see the [install guide](../guides/install-guide.md)) and can check any release with `auditex verify` ([verify command](../reference/verify-command.md)) or by hand as [Verify an Auditex release](release-verification.md) describes. Tag and publish only once `make release-check` is green. This process applies to every release, including maintenance patches, and to forks.

Pushing the tag runs `.github/workflows/publish.yml`. It publishes through PyPI Trusted Publishing: GitHub's OIDC token is exchanged for a short-lived upload token, so no PyPI token is stored anywhere. Its `gate` job asks PyPI whether a trusted publisher matches the workflow; while none does, the run writes a notice and stops, and nothing is built, attested or uploaded. Once the repository variable `PYPI_PUBLISHER_LIVE` is `true`, that same answer fails the run instead, so a renamed workflow or environment cannot skip a release silently. Once a publisher matches, the `build` job checks that the tag is annotated, is the `pyproject.toml` version and points at a commit on `main`, runs `make dist` with the pinned setuptools on Python 3.15, checks that the Auditex release key signed the tag and that the `SHA256SUMS` list in its message equals this build (`scripts/release-tag.py check`), builds twice more from clean clones and requires the same `SHA256SUMS` as `dist/`, and records GitHub build provenance over every file in `SHA256SUMS` and an SBOM attestation for the wheel and the sdist. The `install` job installs that wheel on Python 3.11 and 3.15, from wheels only, and runs `auditex doctor`, an offline run and the demo; nothing is uploaded when it fails. The `publish` job uploads only the wheel and sdist, with PEP 740 attestations, from the `pypi` environment. The run keeps the whole `dist/` folder as its `dist` artifact for 90 days.

The GitHub environment `pypi` exists and its deployment policy admits only tags matching `[0-9][0-9][0-9][0-9].*` (calendar releases) or `v*` (the releases before them), and the repository tag ruleset "release tags" lets only administrators create, move or delete tags matching either pattern, so a branch push, a manual run or a non-admin tag cannot publish. PyPI's trusted publisher matches repository, workflow file and environment, not the ref, so keep both.

The PyPI trusted publisher (owner `magrathean-uk`, repository `auditex`, workflow `publish.yml`, environment `pypi`) was added on 10 December 2026 and the repository variable `PYPI_PUBLISHER_LIVE` is `true`, so a lost match fails the run instead of skipping it. To recreate it on a fork, add the same publisher at <https://pypi.org/manage/project/auditex/settings/publishing/> and set `gh variable set PYPI_PUBLISHER_LIVE --body true`. The old PyPI API token can be revoked on PyPI.

Without a matching publisher, upload by hand after `make dist-check` passes: `twine upload dist/auditex-YYYY.M.N-py3-none-any.whl dist/auditex-YYYY.M.N.tar.gz`, with the maintainer's PyPI upload token, kept out of the repository and the shell history. Do not upload by hand once the workflow publishes: PyPI refuses a file name twice, so whichever upload comes second fails.

### Internal tools

[`scubagear-export-adapter.md`](scubagear-export-adapter.md) describes an internal, experimental tool for assessing ScubaGear exports. It is not a supported product surface.

## Lab tools

`tenant-bootstrap/` seeds lab tenant data and contains writable operations. `run-enterprise-audit.sh` runs bootstrap before audit by default; it is not a production audit shortcut. Inspect its `--help` and the selected configuration before any separately authorized lab work. Keep lab credentials and outputs separate from customer audits, in the git-ignored `runs` and `.secrets` folders under `tenant-bootstrap`. Its only `azure_tenant_audit` is a forwarder to `src/azure_tenant_audit`.

The supported layout is this repository checkout. `tenant-bootstrap/scripts/run-audit-collector.sh` runs the engine in `src/` with `configs/collector-definitions.json` and `configs/collector-permissions.json` from the repository root. The kit has no collector files of its own. Outside a checkout, the script runs the installed `azure_tenant_audit` with the files of that package.

The lab audit wrappers use `exchange_policy` for read-only Exchange evidence. The reader app needs the Exchange grants and role in [Reader app permissions](../guides/reader-app-permissions.md), and the machine needs PowerShell and ExchangeOnlineManagement. A missing grant or session leaves an evidence gap.

Both Bash bootstrap wrappers write a local parent manifest and record the same `bootstrapRunId` in the identity and workload manifests. Verification checks that the seeding evidence belongs to the current invocation. For an offline fixture replay, pass the parent run folder with `--bootstrap-run-dir`. The replay attaches matching completed seed records from its sibling folders and can still read seed records kept directly in a legacy run folder.

Of the Intune objects that the seeders can create, `intune_depth` reads the iOS and Android app protection policies, and the `windows365` probe reads the Cloud PCs and their provisioning policies. No collector reads device categories or enrollment configurations.

The response plane is hidden by default and guarded separately. Do not enable it for an ordinary audit. Agent command templates under `agent/` hold read-only audit commands only; lab seeding is not offered there.

### Pending playground checks

Offline and mock-tenant checks do not verify live provider serialisation. Before claiming live parity:

- Confirm how `Get-OrganizationConfig | Select-Object Identity,Name,AuditDisabled` serialises `Identity`.
  The `org_config` adapter withholds an unreadable identity; do not substitute an assumed name.
- Confirm unlicensed-tenant errors for the two ATP licence reads. Paired generic command failures are
  marked `licence_inferred`; the rule projection withholds them rather than asserting no licence.
- Confirm Power Platform `listTenantSettings` accepts the body-free POST with `api-version=2020-10-01`, the version Learn documents.

### Entra Free directory fixtures

`tenant-bootstrap/scripts/seed-free-directory.py` is a separate lab writer for
unlicensed directory scenarios. Its fixed fixture set contains disabled users,
assigned mail-disabled security groups, single-tenant applications and disabled
service principals, with membership/ownership links between the new fixtures.
Its write operations are limited to those directory objects and links.

Print an offline plan first:

```sh
.venv/bin/python tenant-bootstrap/scripts/seed-free-directory.py \
  --tenant-id "$TENANT_ID" --domain example.onmicrosoft.com \
  --prefix auditex-lab-example --output-dir outputs/free-directory-plan
```

For an authorized lab, repeat with `--execute` and a new output directory.
Execution uses the explicitly selected tenant's Azure CLI session, checks its
verified domain, fixture-name collisions and dynamic licence assignments, and
records created IDs incrementally in a private manifest. Keep that manifest for
review of partial runs. The broader enterprise bootstrap profile is a separate
workload/licensing flow.

Use normal `auditex probe live` and `auditex run` for read-only before/after
collection.

To exercise a completed free-directory lab, use its private seed manifest:

```sh
.venv/bin/python tenant-bootstrap/scripts/exercise-free-directory.py \
  --seed-manifest outputs/free-directory-seed/manifest.json --action apply \
  --output-dir outputs/free-directory-change-plan
```

Add `--execute` with a fresh output directory to swap the fixture application's
owner and one member of the inner nested group. Capture a baseline first, then
the changed state, using `auditex run --collectors identity,licensing,directory_relationships`
and the same tenant, profile and collection limits. `directory_relationships`
is selected by the `full` preset and by no auditor profile; it records explicit link coverage. The scenario verifies all fixture
identities, disabled account state, empty app permissions/credentials, and
unlicensed assigned groups before reference-only mutations. Each operation is
journaled privately; uncertain writes are not retried.

Use `--action restore --execute` with another new output directory to restore
the exact baseline links, including after a known partial application. Capture
and compare the restored audit. Unexpected identities or link changes stop the
scenario for review; manifests retain the attempted requests.
