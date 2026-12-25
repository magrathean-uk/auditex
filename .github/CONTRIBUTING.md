# Contributing to Auditex

The planned feature series of Auditex is complete, and releases carry calendar versions. Security reports are still read (see [SECURITY.md](SECURITY.md)); other issues and pull requests are welcome but may not be answered or merged. The Apache License 2.0 lets you fork and maintain your own copy.

Start with a focused change and describe the operator problem it solves. For a bug, include a minimal synthetic example and expected behavior. Keep tenant evidence and credentials out of issues, commits, fixtures, and screenshots. Report vulnerabilities using [SECURITY.md](SECURITY.md).

## Development environment

Use Python 3.11, 3.12, 3.13, 3.14 or 3.15 from a source checkout:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[test]'
```

This test-only environment runs the default suite with optional SDK tests skipped; use `python -m pytest -ra` to see the reasons. For the complete normal suite, create a separate environment and install `python -m pip install -e '.[test,google,mcp]'`, then run `python -m pytest -ra`. Check that the Google client error cases and `tests/test_mcp_run_not_found.py` run. External acceptance inputs are separate from this suite. Local tooling and optional adapters are described in [the runbook](../docs/development/runbook.md).

The rules that every change has to keep are in [AGENTS.md](../AGENTS.md): what must stay true, which checks each kind of change needs, and what needs the maintainer's approval first.

## Make and verify the change

Keep audit and probe operations read-only with respect to production tenants. Keep message bodies and file contents outside audit collection. Lab bootstrap and guarded response paths have a separate scope; do not introduce them into normal audit flows.

Run the checks that exercise your change:

```bash
python -m pytest tests/test_cli.py
make lint
make test
make contract-smoke
./scripts/oss-taint-scan.sh
```

The first command is an example of a focused test. Select the test modules for the affected provider or behavior. `make lint` checks Python compilation and then runs Ruff (`ruff check .`, the pre-commit hook's rules, at the version pinned in the `dev` extra: `python -m pip install -e '.[dev]'`); it does not check formatting or types. `make contract-smoke` deletes and recreates `outputs/ci-contract` and compares the outputs with recorded digests, which an intended output change has to record again (the runbook gives the command); use it for changes to collectors, normalization, schemas, reports, evidence references, or customer packs. Do not store valuable runs there.

Run `pre-commit install` once so Ruff, the whitespace checks and a staged-file gitleaks scan run on every commit. Before a release, `make release-check` chains lint, tests, the acceptance replays, contract smoke, the archive build, the reproducible-build check (`make repro-check`), the rule-pack drift check, the taint scan and a gitleaks scan of the tree.

For documentation-only changes, check command definitions, relative links, and agreement with the output contract. State which checks were run and which were skipped. Offline checks do not establish live tenant coverage.

## Keep contracts aligned

When public commands or artifacts change, update the relevant operator docs and tests. Permission changes need matching collector definitions, permission maps, scope catalog, generated setup guidance, and ledger behavior. Preserve the separate Google Workspace provider path.

The [output contract](../docs/reference/output-contract.md) describes required artifacts and evidence references.

## Pull requests and licensing

Explain the change, its validation, and any remaining limitation. Preserve unrelated work and existing attribution. Keep contributions compatible with the project's [Apache 2.0 license](../LICENSE) and record third-party origins in [third-party notices](../docs/legal/third-party-notices.md) and the [provenance notes](../docs/provenance/provenance.md) where relevant. Do not copy code or data whose license you cannot establish. By contributing you license your contribution under the Apache License 2.0 and confirm you have the right to do so. Sign each commit cryptographically (`git commit -S`); a `Signed-off-by` line is not needed.
