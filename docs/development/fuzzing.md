# Fuzzing

`fuzz/` holds eight coverage-guided harnesses over the offline paths. They take synthetic input only and never write to a
tenant, read message bodies or file content, or touch the network. The tree is a development tool: it is not packaged.
How to run a target, and the extra oracles of the last four: `fuzz/README.md`.

## Targets

| Harness | What it stresses |
|---|---|
| `graph_normalise`, `google_normalise` | The normalisers read untrusted collector JSON of any shape. They are meant to degrade into gaps and diagnostics, not raise. |
| `offline_replay` | The whole offline run: sample sanitising, normalisation, findings, bundle finalisation and the bundle's own validation. |
| `bundle_verify` | Reading and verifying a run bundle someone has edited: hash manifest, symlinks, extra files, validation, `RunBundle` readers. |
| `assessment_import` | Importing ScubaGear, Maester and Monkey365 results and the ScubaGear export adapter. |
| `report_render` | Every report format and profile over an edited bundle: escaping, CSV formula prefixes, strict JSON, no host paths. |
| `mcp_inputs` | Every MCP tool with hostile paths and references: confinement to the root, no decoy reads, no host paths in results. |
| `cli_redaction` | Every redactor and parser with secret flags in every spelling: a planted canary must never come back out. |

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
`common.guarded()` (no writes) or `common.sandbox()` (writes only to a private temp directory). Keep a template in
`common.template_dir()`, which the run removes, undo a patch of a module when the input ends, and judge dates at `common.AS_OF_INSTANT`,
the instant an offline replay uses. Catch `EXPECTED` only around the call that may refuse the input, not around the oracles.

## Campaign results (December 2026)

One campaign between 6 and 9 December 2026, triaged in six fix batches, each against `main` as it stood at that stage.

### Where it ran

| Run | Hardware | Length | Executions |
|---|---|---|---|
| Local and Linux smoke runs | developer machine (fallback engine), Linux x86 (Atheris), 2 min to 30 s per target | short | not totalled |
| Isambard-AI smoke jobs | GH200 nodes, kit and harness shake-down | short | not totalled |
| Isambard-AI segment 0 | 8 GH200 nodes (8 x 288 Grace cores, 34 Atheris workers per target per node; 32 GPUs) | 24 h | about 14.6 billion |
| Isambard-AI segment 1 | the same 8 nodes, newer harnesses | 24 h | about 9.1 billion |
| Linux build server, run 1 | 24 of 32 x86 cores, 3 workers per target | about 22 h | about 176 million |
| Linux build server, run 2 | the same, on the batch 4-5 fixes | 24 h | about 237 million |

The fast targets (`google_normalise`, `graph_normalise`, `cli_redaction`) account for almost all executions; the whole-run
targets (`offline_replay`, `report_render`, `assessment_import`) run at about 0.5 to 3 inputs per second per worker under
Atheris, so they saw roughly 8 to 15 million inputs each per Isambard segment. Final line coverage of `src/` per target, measured on
a sample of each corpus: 13 to 14% for the normalisers and `cli_redaction`, 16% for `assessment_import`, 22% for
`bundle_verify`, about 30% for `offline_replay`, `report_render` and `mcp_inputs`. Isambard GPU time was about 1,550
GPU-hours (8 nodes x 4 GPUs x 48 h).

### Bugs found and fixed

Counted as unique crash groups (exception type and innermost product line, or oracle failure), after replaying every stored
input against the branch. "Already fixed" means a group whose inputs no longer crash on the fix branch because an earlier
batch removed the cause.

| Batch | Source | Groups | New fixes | Already fixed | Harness or test fixes |
|---|---|---|---|---|---|
| 1 | first local and Linux harness runs | 2 | 2 (CSV formula injection, NUL argument to the command runner) | 0 | 0 |
| 2 | the same runs | 7 | 7 (normaliser and replay shapes; unknown top-level sample keys now ignored) | 0 | 0 |
| 3 | Isambard smokes | 22 | 15 | 6 | 1 (MCP oracle) plus 2 kit fixes |
| 4 | Linux server run 1 | 19 | 19 | 0 | 1 (MCP recorder leaked across tests) |
| 5 | Isambard segment 0 | 33 | 6 (2 root causes), plus the hang and memory blow-up below | 27 | 1 (logging left disabled by a test) |
| 6 | Linux server run 2 and Isambard segment 1 | 30 | 3 | 27 | 0 |

Every product fix has a test that failed first. No group is left open and `fuzz/known-crashes.txt` is empty. Segment 1 found
nothing new: its 27 groups, 89 unique hang inputs and about 10,500 unique libFuzzer crash files (killed workers that kept no
traceback) all replay clean on the batch 6 branch.

### Notable classes

- **Wrong-verdict risks.** Evidence of the wrong shape used to read as "off" or "clean" in places: conditional access risk
  levels that were not a list, a DNS posture section that was not an object, a licence plan list that was not a list, an
  unrecognised Google 2-step row. These now read as unknown or not assessed, never as a pass. One replay exited 0 on a
  bundle that failed its own validation; it now exits 1.
- **CSV formula injection.** Finding or evidence text starting with `=`, `+`, `-`, `@`, tab or carriage return reached a
  report CSV cell unprefixed. All CSV writers now go through one helper that prefixes such cells.
- **Credential fields in report packs.** Fields carrying credential-shaped keys (`credentialId`, `secretText`,
  `applicationCredentials`) were copied from replayed evidence into finding evidence, so the report pack failed the
  bundle's own AI-safe check. App credential rows now keep only the collector's fields, and mail-flow rule names and
  recipient lists keep text only. The bundle's own safety check caught every case and marked the bundle invalid.
- **Memory blow-up.** Shaping a deeply nested ScubaGear section was exponential in nesting depth (inputs of 17 to 29 bytes
  reached up to 16.7 GB and ran past the 20 s limit). Sections nested deeper than any seen shape are now withheld as an unseen shape before they are shaped.
- **Robustness.** Over-long paths (`ENAMETOOLONG` on CPython 3.11 to 3.13), non-UTF-8 text in the evidence index, infinite
  or non-numeric counts, unhashable labels and non-list fields across normalisation, validation, report rendering and the
  MCP helpers: each now degrades to a validation issue, an unknown or an omitted section.

### Lessons

- The GPU model loop added little. Two open models proposed seeds and dictionary tokens from coverage gaps in about 5,100
  rounds (some 93,000 seeds), keeping the GPUs busy for about 450 of the 1,550 GPU-hours. About one round in five moved
  sampled coverage at all; coverage per target was the same after segment 1 as after segment 0, and segment 1, with 45,000
  more model seeds, found no new bug. The 24-core Linux server found 19 new groups in its first day; the 8-node segment
  running beside it found 7 not already known. For this code base, CPU fuzzing with structure-aware harnesses and strong
  oracles was what paid.
- The oracles found more than the exception checks: the bundle's own validation, the AI-safe key scan and the strict JSON
  and CSV checks turned up the privacy and wrong-output bugs; plain exceptions were mostly robustness.
- Replaying every stored input on Linux matters: the `ENAMETOOLONG` group reproduces only on CPython 3.11 to 3.13.

## Red-team results (December 2026)

The attack loops that ran after this campaign are in the security model,
[Adversarial testing results](../reference/security-privacy.md#adversarial-testing-results): MCP prompt-injection round 8
(Mistral 0 and Qwen 1 confirmed of 936 planted strings each, 88 of 1,024 strings unreached; about 15.9 GPU-hours over
the whole MCP loop) and
the local-answer attack loop round 4 (0 tricks; 43.26 GPU-hours over its four rounds). The one round-8 trick, a fake
tool result in a Google group name, led to fencing every MCP tenant string as `⟦tenant data: …⟧`.
