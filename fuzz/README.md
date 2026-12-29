# Local fuzz harnesses

Coverage-guided fuzzing of the offline paths of Auditex with synthetic inputs only. This tree is not shipped: it is in
neither `pyproject.toml` `[tool.setuptools.data-files]` nor `shipped_content.py`. Design, oracles and triage: `docs/development/fuzzing.md`.

## Run one target

```sh
python3 -m venv .venv && .venv/bin/pip install -e ".[test,google,mcp]"
.venv/bin/pip install -r fuzz/requirements.txt          # optional: Atheris, see Engine
.venv/bin/python fuzz/run.py graph_normalise --seconds 120
.venv/bin/python fuzz/run.py offline_replay --seconds 300 --corpus work/corpus --crashes work/crashes -- -jobs=1
make fuzz-smoke                                          # every target for 30 s
```

CLI (the one the Isambard kit calls): `python fuzz/run.py <target> [--seconds N] [--corpus DIR] [--crashes DIR] [-- atheris args]`.
Other flags: `--engine auto|atheris|fallback`, `--timeout S` (per input; a hang is a crash), `--seed N`, `--stop-on-crash`, `--strict`.
Arguments after `--` go to libFuzzer. Exit code 0 marks a clean run. The runner returns 77 for a new crash, a known crash
with `--strict`, or worker exit codes 66, 70, 71 and 77. It returns 2 for usage or setup failure, or a worker that exited
0 without readable statistics. Other worker exit codes pass through. The last
output line is `FUZZ-SUMMARY {json}` (engine, execs, execs per second, coverage, crashes); the same JSON is in
`<crashes>/summary.json`. Run on Linux for anything long; set `AUDITEX_FUZZ_TMP` (for example `/dev/shm`) to move
the temporary directory. The parent process owns it: per-input sandboxes, template bundles and the throwaway environment sit in it, and it is
removed when the run ends, fails or is stopped with Ctrl-C or SIGTERM. The corpus and crash directories stay.

## Targets

| Target | Entry point | Expected exceptions |
|---|---|---|
| `graph_normalise` | `azure_tenant_audit.normalize.build_normalized_snapshot` and `build_normalization_diagnostics` | `EndpointEvidenceError` |
| `google_normalise` | `auditex.google_workspace.normalize.build_google_normalized_snapshot` | none |
| `offline_replay` | `azure_tenant_audit.cli.main(["--offline", "--sample", ...])` and `auditex.cli.main(["google", "run", "--offline", ...])`, in-process on a temp dir | none; exit code 0, 1 or 2 |
| `bundle_verify` | `azure_tenant_audit.bundle_integrity.verify_bundle_hashes` and the `auditex.run_bundle.RunBundle` readers (incl. `recomputed_validation` = `contracts.build_validation_report`) on a mutated copy of a replayed bundle | `UnsafeRunFileError` |
| `assessment_import` | `auditex.external_assessments.import_assessment` (ScubaGear, Maester, Monkey365) and `validate_assessment`; `auditex.scubagear_export.load_export`, `load_results`, `assess_export_in_memory`; `auditex.rule_assessment.assess_scubagear_export` | `ValueError`, `UnsafeRunFileError` |
| `report_render` | `auditex.reporting.render_report` and `preview_report` (json, md, csv, html, sarif, oscal; shareable and customer-pack profiles; the `auditex.exporters` built-ins call the same) over a mutated copy of a replayed M365 or Google bundle | `ValueError`, `UnsafeRunFileError`, `RedactionError` |
| `mcp_inputs` | every tool of `auditex.mcp_registry.served_handlers(mcp_server.tool_handlers(), include_active=True)` (confinement in `mcp_paths`, result shaping, references), in-process on a temp `AUDITEX_MCP_ROOT`; `run_cli_command` is a recorder | `ValueError` (incl. `McpPathError`), `McpToolError`, `UnsafeRunFileError`, `RedactionError`, not-found file errors |
| `cli_redaction` | `secret_hygiene.redact_argv` and `redact_command_string`, `auth_runtime.scrub_command_line`, `command_runner.redact_command` and `run_cli_command`, `google_workspace.run.scrub_google_command_line`, `response._scrub_command_line`, and the CLI argument parsers' error text | none |

The four newer targets add oracles. `assessment_import`: an accepted import passes strict `validate_assessment`, repeats exactly, carries the input's SHA-256 and every evidence pointer resolves in the input.
`report_render`: no planted HTML tag or attribute breakout unescaped in html, no cell with a planted formula prefix in csv, the run root path never in shareable or customer-pack output, valid JSON from json, sarif and oscal.
`mcp_inputs`: no read of the decoy directory beside the root (checked by inode, also for directory-relative opens), no change to it, no recorded command naming a path outside the root, no sandbox path in a result or error text, JSON-serialisable results.
`cli_redaction`: a unique canary carried by any flag of a redactor's inventory (written in the harness, not read from the product) appears nowhere in the redacted argv, the redacted command string, a `run_cli_command` result or a parser's output.

A crash is: an uncaught exception outside the expected set, a hang (`--timeout`), a result that is not JSON-serialisable,
a bundle the replay writes that fails its own `validation.json` or hash check, a changed manifest-listed file that still
verifies, or any network, subprocess or out-of-sandbox write attempt (an audit hook, armed only while a harness runs).

## Engine

Atheris 3.0.0 (libFuzzer with Python coverage over `src/`), pinned in `fuzz/requirements.txt`, not in the main install.
- Verified: Linux x86_64, CPython 3.12 (wheel). 3.0.0 has x86_64 manylinux wheels for CPython 3.11 to 3.13 and a source
  distribution.
- Linux aarch64: PyPI has no aarch64 wheel for any Atheris release, so it builds from the 3.0.0 source distribution and needs
  clang with libFuzzer. Not tried yet (no aarch64 host in this slice); `--engine auto` falls back if the install fails.
- 3.1.0 is not pinned: x86_64 wheels for CPython 3.12 to 3.14 only and no source distribution.
- macOS and CPython 3.14 or later (3.15 on the Mac): no usable wheel. The **fallback engine** runs there.

Fallback engine (same harnesses, same crash recording): random byte mutation of the corpus, corpus growth on new line
coverage (`sys.monitoring`, CPython 3.12 and later), SIGALRM time limit on POSIX. It reaches fewer paths than libFuzzer, so
use Atheris wherever it installs.

## Layout

- `fuzz/run.py` engine CLI; `common.py` sandbox guards, byte provider, JSON mutation; `seeds.py` seed builder;
  `targets/<name>.py` one harness each (`NAME`, `EXPECTED`, `setup()`, `TestOneInput(data)`); `known-crashes.txt` triaged signatures.
- Seeds (`python fuzz/seeds.py --out DIR [target...]`, also automatic when the corpus is empty): synthetic tenants from
  `scripts/synth_tenants` plus `examples/` samples as `seed-NNN.json`, and short `edit-NNN.bin` streams. Input starting with `{` is the
  sample itself; any other input picks a seed document and drives structure-aware edits.
- Default output: `fuzz/out/corpus/<target>/` and `fuzz/out/crashes/<target>/` (git-ignored). In the crash directory:
  `crash-<site>-<input>` is the input, `crash-....txt` its traceback, plus `run.log`, `stats.json`, `summary.json`. One file per distinct
  `ExceptionType|path:line`. Keep crash inputs out of the repo. `stats.json` appears once import, instrumentation and `setup()`
  are done (`phase` `fuzzing`, `startup_seconds`), before the first input, is written again at every
  new crash, and with the fallback engine ends with `phase` `done`. It is replaced whole, so a killed worker leaves the last complete one.
  Without it `summary.json` still holds the worker's exit code. `run.log` is written line by line, so a stopped run keeps its log so far.
