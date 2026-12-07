# Fuzzing

`fuzz/` holds four coverage-guided harnesses over the offline paths. They take synthetic input only and never write to a
tenant, read message bodies or file content, or touch the network. The tree is a development tool: it is not packaged.
How to run a target: `fuzz/README.md`.

## Why these four

| Harness | What it stresses |
|---|---|
| `graph_normalise`, `google_normalise` | The normalisers read untrusted collector JSON of any shape. They are meant to degrade into gaps and diagnostics, not raise. |
| `offline_replay` | The whole offline run: sample sanitising, normalisation, findings, bundle finalisation and the bundle's own validation. |
| `bundle_verify` | Reading and verifying a run bundle someone has edited: hash manifest, symlinks, extra files, validation, `RunBundle` readers. |

## Oracles

1. An exception outside the harness's documented set (`EXPECTED` in each target file).
2. A hang: `--timeout` (libFuzzer's timeout under Atheris, SIGALRM in the fallback engine).
3. A bundle the replay writes that has `valid: false` in `validation.json` or fails `verify_bundle_hashes`. The one exception
   is the product's refusal of a sample mixing two tenants' evidence: exit 1 with only `tenant_identity_conflict` issues
   (`REFUSAL_CODES` in `offline_replay.py`). An MCP tool error is checked as the client receives it (`client_error_text`).
4. A tampered file that the manifest lists and that still verifies (only when `bundle-hashes.json` and `run-manifest.json` are untouched).
5. Any network call, subprocess, or write outside the per-input sandbox. An audit hook checks `open` for writing, the
   mutating `os` and `shutil` events, `sqlite3.connect`, sockets and process creation; the HTTP client entry points are also
   stubbed. A violation is a `BaseException`, so a broad `except Exception` in product code cannot hide it. Limits: a write through a
   directory descriptor is resolved only for the events that carry one (mkdir, remove, rename and similar); a relative path in an
   `open` event is read against the sandbox, which is the working directory during an input.

## Triage

A crash is recorded once per `ExceptionType|path-under-src:line`. Read the `.txt` traceback, reproduce by feeding the crash file to
`TestOneInput` (or `python fuzz/run.py <target> --corpus <dir containing it> --seconds 1`), then either fix the product code with a
failing-then-passing test (the normal rules in `AGENTS.md`) and delete its line from `fuzz/known-crashes.txt`, or decide it is expected and add
the exception to the target's `EXPECTED` with a comment. Entries in `known-crashes.txt` keep `make fuzz-smoke` green while a finding is open;
`--strict` ignores the list. A line number that moves makes a signature stale, which re-opens it on purpose.

## Adding a harness

Add `fuzz/targets/<name>.py` with `NAME`, `EXPECTED`, `setup()` and `TestOneInput(data: bytes)`; list it in `fuzz/targets/__init__.py`,
give `fuzz/seeds.py` its seed set, add it to `FUZZ_SMOKE_TARGETS` in the Makefile and to `SMOKE` in `tests/test_fuzz_smoke.py`. Run product code inside
`common.guarded()` (no writes) or `common.sandbox()` (writes only to a private temp directory).
