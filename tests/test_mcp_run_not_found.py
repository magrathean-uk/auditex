"""A run path that is well formed and under the MCP root but names nothing is answered as not found, with its own
code; every real refusal keeps its fixed text, and the answer is no existence oracle beyond the caller's own spelling."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import mcp_client_view as client
import pytest

from auditex.mcp_registry import TOOL_REGISTRY, path_reference
from azure_tenant_audit.cli_guard import bind_run_or_not_found
from azure_tenant_audit.guarded_io import (
    RunNotFoundError,
    UnsafeRunFileError,
    guard_session,
)

UNSAFE = "Refusing run: unsafe input."
RUN_ARGS = ("run_dir", "run_dirs", "run_a", "run_b")


@pytest.fixture
def root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    base = tmp_path / "mcp-root"
    base.mkdir(mode=0o700)
    monkeypatch.setenv("AUDITEX_MCP_ROOT", str(base))
    return base.resolve()


def _tools_with_run_path() -> list[str]:
    return sorted(entry.name for entry in TOOL_REGISTRY if set(entry.path_args) & set(RUN_ARGS))


def _arguments(tool: str, value: Any) -> dict[str, Any]:
    entry = next(item for item in TOOL_REGISTRY if item.name == tool)
    arguments: dict[str, Any] = {}
    for name in entry.path_args:
        if name in ("run_a", "run_b", "run_dir"):
            arguments[name] = value
        elif name == "run_dirs":
            arguments[name] = [value]
        elif name == "assessment_paths":
            arguments[name] = ["assessment.json"]
    return arguments


def _call(tool: str, value: Any) -> tuple[bool, str]:
    result = client.call(client.server(), tool, _arguments(tool, value))
    return bool(result.is_error), client.text(result)


def test_every_tool_that_takes_a_run_path_is_covered() -> None:
    assert _tools_with_run_path() == [
        "auditex_api_inventory", "auditex_compare_external_assessments", "auditex_compare_runs",
        "auditex_diff_runs", "auditex_enterprise_handoff", "auditex_list_blockers", "auditex_local_answer",
        "auditex_notify_preview", "auditex_permissions_ledger", "auditex_probe_summarize", "auditex_proof_table",
        "auditex_report_analyze", "auditex_report_preview", "auditex_summarize_run",
    ]


@pytest.mark.parametrize("tool", _tools_with_run_path())
def test_a_missing_in_root_run_is_not_found_on_every_tool(root: Path, tool: str) -> None:
    failed, text = _call(tool, "runs/synth-m365-control")
    assert failed
    assert "No run at runs/synth-m365-control (run_not_found); " in text, text
    assert "run_dir_ref" in text
    assert "unsafe input" not in text
    assert str(root) not in text and str(root.parent) not in text and "mcp-root" not in text


def test_an_absolute_in_root_spelling_is_echoed_relative_to_the_root(root: Path) -> None:
    failed, text = _call("auditex_summarize_run", str(root / "outputs" / "gone"))
    assert failed
    assert "No run at outputs/gone (run_not_found)" in text
    assert str(root) not in text


def test_a_reference_to_a_run_that_is_gone_is_not_found(root: Path) -> None:
    run = root / "outputs" / "was-here"
    reference = path_reference(str(run))
    assert reference is not None
    failed, text = _call("auditex_list_blockers", reference)
    assert failed
    assert "No run at outputs/was-here (run_not_found)" in text
    assert str(root) not in text and reference not in text


def test_a_plain_file_where_a_run_folder_was_named_is_not_found(root: Path) -> None:
    (root / "notes.txt").write_text("x", encoding="utf-8")
    failed, text = _call("auditex_summarize_run", "notes.txt")
    assert failed
    assert "No run at notes.txt (run_not_found)" in text


def _present_run(root: Path, name: str) -> None:
    run = root / name
    run.mkdir(mode=0o700)
    (run / "run-manifest.json").write_text("{}", encoding="utf-8")


def test_a_missing_second_run_is_named_by_its_own_spelling(root: Path) -> None:
    _present_run(root, "first-run")
    result = client.call(client.server(), "auditex_diff_runs", {"run_a": "first-run", "run_b": "nowhere/b"})
    text = client.text(result)
    assert result.is_error and "No run at nowhere/b (run_not_found)" in text, text
    assert "first-run" not in text.split("No run at", 1)[1].split(";", 1)[0]


def test_a_missing_later_item_of_a_run_dirs_list_is_named_by_its_own_spelling(root: Path) -> None:
    _present_run(root, "first-run")
    _present_run(root, "second-run")
    result = client.call(client.server(), "auditex_compare_runs",
                         {"run_dirs": ["first-run", "second-run", "nowhere/third"]})
    text = client.text(result)
    assert result.is_error and "No run at nowhere/third (run_not_found)" in text, text
    assert "No run at first-run" not in text and "No run at second-run" not in text


def test_an_exotic_but_shaped_spelling_is_echoed_unchanged(root: Path) -> None:
    failed, text = _call("auditex_summarize_run", "runs/Tenant ä 1")
    assert failed and "No run at runs/Tenant ä 1 (run_not_found)" in text


def test_a_very_long_spelling_keeps_the_ordinary_refusal(root: Path) -> None:
    failed, text = _call("auditex_summarize_run", "a" * 300)
    assert failed and UNSAFE in text and "run_not_found" not in text


# --- every real refusal is unchanged ------------------------------------------------------------


def _in_root_link(root: Path, name: str, target: Path) -> None:
    (root / name).symlink_to(target, target_is_directory=True)


def test_a_symlink_to_a_folder_in_the_root_is_still_unsafe(root: Path) -> None:
    (root / "real").mkdir(mode=0o700)
    _in_root_link(root, "alias", root / "real")
    failed, text = _call("auditex_summarize_run", "alias")
    assert failed and UNSAFE in text and "run_not_found" not in text


def test_a_dangling_symlink_in_the_root_is_still_unsafe(root: Path) -> None:
    _in_root_link(root, "dangling", root / "no-such-target")
    failed, text = _call("auditex_summarize_run", "dangling")
    assert failed and UNSAFE in text and "run_not_found" not in text


def test_a_path_through_a_symlinked_folder_is_still_unsafe(root: Path) -> None:
    (root / "real").mkdir(mode=0o700)
    _in_root_link(root, "alias", root / "real")
    failed, text = _call("auditex_summarize_run", "alias/missing")
    assert failed and UNSAFE in text and "run_not_found" not in text


def test_a_symlink_that_leaves_the_root_is_still_refused_as_outside(root: Path, tmp_path: Path) -> None:
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    _in_root_link(root, "escape", outside)
    failed, text = _call("auditex_summarize_run", "escape")
    assert failed and "is outside the MCP root" in text and "run_not_found" not in text
    failed, text = _call("auditex_summarize_run", "escape/missing")
    assert failed and "is outside the MCP root" in text and "run_not_found" not in text


@pytest.mark.parametrize("value, expected", [
    ("../x", "must not contain '..'"),
    ("runs/../../x", "must not contain '..'"),
    ("~/x", "must not start with '~'"),
    ("runs/\x00x", "contains a NUL byte"),
    ("runs/<U+FE0F>x", "holds a display label"),
    ("runs/[host path]/x", "holds a display label"),
    ("auditex-path:v2:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "not a path reference this server issued"),
    ("auditex-path:v1:abc", "not a path reference this server issued"),
])
def test_traversal_display_spelling_and_forged_references_keep_their_refusals(
    root: Path, value: str, expected: str,
) -> None:
    failed, text = _call("auditex_summarize_run", value)
    assert failed and expected in text and "run_not_found" not in text, text


@pytest.mark.parametrize("value", ["runs/a\nb", "runs/a\x1bb", "runs/a‮b", "runs/a​b"])
def test_control_and_format_characters_keep_the_ordinary_refusal(root: Path, value: str) -> None:
    failed, text = _call("auditex_summarize_run", value)
    assert failed and UNSAFE in text and "run_not_found" not in text, text


def test_a_reference_for_another_root_is_refused_as_foreign(
    root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    other = tmp_path / "other-root"
    other.mkdir(mode=0o700)
    foreign = path_reference(str(other / "run"), other.resolve())
    assert foreign is not None
    failed, text = _call("auditex_summarize_run", foreign)
    assert failed and "not a path reference this server issued" in text and "run_not_found" not in text


# --- no existence oracle ----------------------------------------------------------------------


def test_a_path_outside_the_root_gives_the_same_refusal_whether_or_not_it_exists(root: Path, tmp_path: Path) -> None:
    present = tmp_path / "present-outside"
    present.mkdir()
    absent = tmp_path / "absent-outside"
    answers = []
    for target in (present, absent):
        for tool in ("auditex_summarize_run", "auditex_diff_runs", "auditex_compare_runs"):
            failed, text = _call(tool, str(target))
            assert failed and "run_not_found" not in text and "No run at" not in text
            answers.append(text.replace(target.name, "<name>"))
    assert len(set(answers)) == 3  # one answer per tool, identical for the existing and the absent folder
    assert answers[:3] == answers[3:]


def test_the_not_found_answer_names_nothing_the_caller_did_not_give(root: Path) -> None:
    (root / "outputs").mkdir(mode=0o700)
    (root / "outputs" / "other-run").mkdir(mode=0o700)
    failed, text = _call("auditex_summarize_run", "outputs/asked-for")
    assert failed
    assert "other-run" not in text and str(root) not in text and str(root.parent) not in text
    assert text.count("No run at") == 1


# --- the engine class --------------------------------------------------------------------------


def test_the_engine_answer_has_its_own_reason_and_stays_a_refusal_subtype(root: Path) -> None:
    with guard_session() as context:
        with pytest.raises(RunNotFoundError) as caught:
            bind_run_or_not_found(context, str(root / "missing"), "missing", "list them")
    error = caught.value
    assert isinstance(error, UnsafeRunFileError) and isinstance(error, OSError)
    assert error.reason == "not_found" and error.shown == "missing"
    assert str(error) == "No run at missing (run_not_found); list them"
    assert str(RunNotFoundError("a")) == "No run at a (run_not_found)."


def test_the_command_line_and_plain_binding_keep_the_unsafe_text(root: Path) -> None:
    with guard_session() as context:
        with pytest.raises(UnsafeRunFileError) as caught:
            context.bind_run(str(root / "missing"))
    assert not isinstance(caught.value, RunNotFoundError)
    assert str(caught.value) == UNSAFE
    assert caught.value.reason is None


def test_a_link_is_not_reported_as_absent_by_the_engine(root: Path) -> None:
    (root / "real").mkdir(mode=0o700)
    _in_root_link(root, "alias", root / "real")
    with guard_session() as context:
        with pytest.raises(UnsafeRunFileError) as caught:
            bind_run_or_not_found(context, str(root / "alias"), "alias")
    assert not isinstance(caught.value, RunNotFoundError) and str(caught.value) == UNSAFE
    assert os.path.islink(root / "alias")
