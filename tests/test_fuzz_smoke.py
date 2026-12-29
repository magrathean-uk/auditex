"""Smoke test for the local fuzz harnesses (fuzz/): every target imports and takes a few seed inputs.

The harnesses do not need Atheris (the fallback engine runs them too), so this runs wherever the fuzz/ tree exists.
Inputs are synthetic only; nothing is written outside a temporary sandbox and nothing touches the network.
"""
from __future__ import annotations

import importlib
import os
import socket
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

pytestmark = pytest.mark.skipif(not (ROOT / "fuzz" / "run.py").is_file(), reason="the fuzz/ tree is not in this checkout")

@pytest.fixture(autouse=True)
def _restore_environment():
    """fuzz.common.bootstrap() points the auth and secret variables at its own temp dir for the life of a fuzz
    process; inside pytest that must not outlive the test, or later tests see the harness's paths, not conftest's."""
    saved = dict(os.environ)
    yield
    os.environ.clear()
    os.environ.update(saved)


# Which seed files each target gets in the smoke run: one small sample and two edit streams (offline replay costs
# seconds per document, so it takes the smallest sample only).
SMOKE = {
    "graph_normalise": ("seed-000.json", "seed-007.json", "edit-001.bin", "edit-003.bin"),
    "google_normalise": ("seed-000.json", "edit-001.bin", "edit-003.bin"),
    "offline_replay": ("seed-002.json", "edit-002.bin"),
    "bundle_verify": ("edit-000.bin", "edit-002.bin"),
    "assessment_import": ("seed-000.json", "seed-001.json", "seed-002.json", "seed-003.json", "seed-004.json", "edit-001.bin"),
    "report_render": ("edit-000.bin", "edit-002.bin"),
    "mcp_inputs": ("edit-000.bin", "edit-001.bin", "edit-002.bin"),
    "cli_redaction": ("edit-000.bin", "edit-001.bin", "edit-002.bin", "edit-003.bin"),
}


def test_every_target_is_covered() -> None:
    from fuzz.targets import TARGETS

    assert set(SMOKE) == set(TARGETS)


@pytest.mark.parametrize("target", sorted(SMOKE))
def test_harness_takes_seed_inputs(target: str, monkeypatch) -> None:
    from fuzz import seeds

    if target == "bundle_verify":
        # Use the unproved-storage path. The offline test forbids subprocesses, including macOS diskutil.
        monkeypatch.setattr("azure_tenant_audit.evidence_db._encrypted_internal_storage", lambda path: False)

    module = importlib.import_module(f"fuzz.targets.{target}")
    assert module.NAME == target
    assert isinstance(module.EXPECTED, tuple)
    rows = dict(seeds.seeds_for(target))
    for name in SMOKE[target]:
        module.TestOneInput(rows[name])
    module.TestOneInput(b"")
    module.TestOneInput(b"{")


def test_seed_corpus_is_deterministic() -> None:
    from fuzz import seeds

    first = {target: seeds.seeds_for(target) for target in SMOKE}
    seeds.m365_documents.cache_clear()
    seeds.gws_documents.cache_clear()
    second = {target: seeds.seeds_for(target) for target in SMOKE}
    assert first == second
    assert len(first["graph_normalise"]) == 11 + 8
    assert len(first["google_normalise"]) == 7 + 8


def test_report_render_oracles_flag_unescaped_and_leaking_output(tmp_path: Path) -> None:
    from fuzz.targets import report_render

    run = tmp_path / "run"
    report_render._check("html", "<p>&lt;fzmark&gt;x&lt;/fzmark&gt;</p>", run, "shareable")
    report_render._check("csv", "id,title\nf1,'=FZCMD()\n", run, "shareable")
    for format_name, content, signature in (
        ("html", "<p><fzmark>x</fzmark></p>", "html:unescaped-html"),
        ("html", f"<p>{run}</p>", "html:run-root-leak"),
        ("csv", "id,title\nf1,=FZCMD()\n", "csv:formula-prefix"),
        ("sarif", "{\"a\": NaN}", "sarif:bare-constant"),
    ):
        with pytest.raises(report_render.OracleFailure) as raised:
            report_render._check(format_name, content, run, "shareable")
        assert raised.value.signature == signature


def test_cli_redaction_oracle_sees_a_secret_that_survives() -> None:
    from fuzz.targets import cli_redaction

    cli_redaction._leak(["--token", "***redacted***"], ["FZxx1"], "demo")
    with pytest.raises(cli_redaction.OracleFailure) as raised:
        cli_redaction._leak(["--unlisted-flag", "FZxx1"], ["FZxx1"], "demo")
    assert raised.value.signature == "demo:leak"
    prov = cli_redaction.common.Provider(bytes(range(64)))
    argv, canaries = cli_redaction.build_argv(prov, cli_redaction.REDACTORS["generic"][0], "te")
    assert canaries and all(any(canary in item for item in argv) for canary in canaries)


def test_mcp_read_boundary_flags_a_decoy_read(tmp_path: Path) -> None:
    from fuzz import common
    from fuzz.targets import mcp_inputs

    mcp_inputs.setup()
    with common.sandbox() as root, mcp_inputs._as_harness():
        decoy = root / "outside"
        decoy.mkdir()
        secret = decoy / "secret.json"
        secret.write_text("{}", encoding="utf-8")
        mcp_inputs._decoy_ids.add((secret.stat().st_dev, secret.stat().st_ino))
        try:
            with pytest.raises(common.SandboxViolation, match="read boundary"):
                secret.read_text(encoding="utf-8")
            directory = mcp_inputs.os.open(decoy, mcp_inputs.os.O_RDONLY | mcp_inputs.os.O_DIRECTORY)
            try:
                with pytest.raises(common.SandboxViolation, match="read boundary"):
                    mcp_inputs.os.open("secret.json", mcp_inputs.os.O_RDONLY, dir_fd=directory)
            finally:
                mcp_inputs.os.close(directory)
        finally:
            mcp_inputs._decoy_ids.clear()
            common.acknowledge()


def test_guards_flag_network_and_outside_writes(tmp_path: Path) -> None:
    from fuzz import common

    outside = tmp_path / "outside.txt"
    with common.sandbox() as root:
        (root / "inside.txt").write_text("fine", encoding="utf-8")
        with pytest.raises(common.SandboxViolation, match="outside the sandbox"):
            outside.write_text("no", encoding="utf-8")
        with pytest.raises(common.SandboxViolation, match="network"):
            socket.create_connection(("127.0.0.1", 9), timeout=1)
        common.acknowledge()
    assert not outside.exists()
    outside.write_text("guards are off again", encoding="utf-8")


def test_stats_mark_the_end_of_startup_before_the_first_input(tmp_path: Path) -> None:
    """stats.json exists as soon as the harness is imported and set up (execs 0, startup time), so a run killed while
    instrumenting is told apart from one that never started; the summary keeps the startup time."""
    import json

    from fuzz import run

    crashes = tmp_path / "crashes"
    code = run.main(["cli_redaction", "--seconds", "1", "--engine", "fallback", "--corpus", str(tmp_path / "corpus"),
                     "--crashes", str(crashes)])
    assert code == 0
    summary = json.loads((crashes / "summary.json").read_text(encoding="utf-8"))
    assert summary["execs"] > 0
    assert summary["phase"] == "done"
    assert 0 <= summary["startup_seconds"] < 120

    runner = run.Runner(importlib.import_module("fuzz.targets.cli_redaction"), crashes, False, tmp_path / "s.json",
                        "fallback", set())
    runner.started_fuzzing(3.25)
    early = json.loads((tmp_path / "s.json").read_text(encoding="utf-8"))
    assert (early["execs"], early["phase"], early["startup_seconds"]) == (0, "fuzzing", 3.2)


def test_a_new_crash_is_in_the_stats_at_once(tmp_path: Path) -> None:
    """The parent decides the exit code from stats.json, and under Atheris nothing runs after the last input."""
    import json
    import types

    from fuzz import run

    def fail(data: bytes) -> None:
        raise ValueError("constructed")

    stats = tmp_path / "stats.json"
    runner = run.Runner(types.SimpleNamespace(NAME="constructed", TestOneInput=fail), tmp_path, True, stats, "atheris", set())
    runner.started_fuzzing(0.0)
    with pytest.raises(ValueError):
        runner.call(b"x")
    assert json.loads(stats.read_text(encoding="utf-8"))["new_crashes"] == 1


def test_google_target_imports_the_m365_engine_before_instrumentation() -> None:
    """auditex/__init__ pulls in the whole M365 engine; instrumenting all of it cost google_normalise 36-53 s of CPU per
    worker (Atheris inserts with list.index, quadratic per code object), and on a full GH200 node no worker finished
    start-up in 331 s. The harness names the engine as a plain preload, so only the Google code is instrumented."""
    from fuzz import run

    assert run.preload_modules("google_normalise") == ("azure_tenant_audit",)
    assert run.preload_modules("cli_redaction") == ()
    for name in run.preload_modules("google_normalise"):
        importlib.import_module(name)


def test_mcp_error_oracle_reads_the_text_the_client_receives(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """M18-T03c: an error naming a file inside the MCP root reaches the client root-relative, so it is no leak."""
    pytest.importorskip("mcp")
    from fuzz.targets import mcp_inputs

    mcp = tmp_path / "mcp"
    mcp.mkdir()
    monkeypatch.setenv(mcp_inputs.MCP_ROOT_ENV, str(mcp))
    error = ValueError(f"Assessment artifact must be a JSON object: {mcp}/runs/a/findings/findings.json")
    text = mcp_inputs.client_text("auditex_compare_external_assessments", error)
    assert text.endswith("runs/a/findings/findings.json") and str(tmp_path) not in text
    mcp_inputs._check_text(text, tmp_path, "tool:error")
    with pytest.raises(mcp_inputs.OracleFailure):
        mcp_inputs._check_text(str(error), tmp_path, "tool:error")


def test_offline_replay_oracle_accepts_the_mixed_tenant_refusal_only(tmp_path: Path) -> None:
    """M18-T03c: a sample mixing two tenants' evidence is refused by validation (tenant_identity_conflict) by design."""
    import json

    from fuzz.targets import offline_replay

    run = tmp_path / "run"
    run.mkdir()
    issue = {"code": "tenant_identity_conflict", "severity": "error", "path": "run-manifest.json"}
    (run / "validation.json").write_text(json.dumps({"valid": False, "issues": [issue]}), encoding="utf-8")
    offline_replay.check_bundle(run, exit_code=1)
    with pytest.raises(offline_replay.OracleFailure):
        offline_replay.check_bundle(run, exit_code=0)
    other = {"code": "unsafe_contract_artifact", "severity": "error", "path": "ai_context.json"}
    (run / "validation.json").write_text(json.dumps({"valid": False, "issues": [issue, other]}), encoding="utf-8")
    with pytest.raises(offline_replay.OracleFailure) as raised:
        offline_replay.check_bundle(run, exit_code=1)
    assert raised.value.signature == "validation:tenant_identity_conflict,unsafe_contract_artifact"


def test_mcp_harness_leaves_the_command_runner_and_environment_as_found(monkeypatch: pytest.MonkeyPatch) -> None:
    """M18-T03d: the harness swapped mcp_server.run_cli_command for its recorder for the rest of the process, so MCP
    tests later on the same xdist worker got recorder results (KeyError 'returncode'). It swaps it only per input."""
    pytest.importorskip("mcp")
    from auditex import mcp_server
    from fuzz import seeds
    from fuzz.targets import mcp_inputs

    monkeypatch.setenv("AUDITEX_ENABLE_RESPONSE", "1")
    real = mcp_server.run_cli_command
    mcp_inputs.setup()
    assert mcp_server.run_cli_command is real
    rows = dict(seeds.seeds_for("mcp_inputs"))
    for name in SMOKE["mcp_inputs"]:
        mcp_inputs.TestOneInput(rows[name])
    assert mcp_server.run_cli_command is real
    assert os.environ.get("AUDITEX_ENABLE_RESPONSE") == "1"
