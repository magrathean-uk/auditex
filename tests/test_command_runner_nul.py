"""M18-T03b: run_cli_command refuses a NUL byte in an argument or the working directory with its normal error."""
from __future__ import annotations

import pytest

from auditex import command_runner
from auditex.command_runner import run_cli_command


@pytest.mark.parametrize("flag", ["--out", "--run-dir"])
def test_nul_in_a_path_value_is_refused_before_it_is_resolved(flag, tmp_path):
    response = run_cli_command(["auditex", "report", flag, "bad\0path"], cwd=str(tmp_path))
    assert response["returncode"] is None
    assert response["error_class"] == "invalid_argument"
    assert "NUL" in response["error"]
    assert response["stdout"] == "" and response["stderr"] == ""
    assert "\0" not in str(response)


def test_nul_in_the_working_directory_is_refused():
    response = run_cli_command(["auditex", "doctor"], cwd="bad\0cwd")
    assert response["error_class"] == "invalid_argument"
    assert response["returncode"] is None


def test_a_refused_command_starts_no_process(monkeypatch, tmp_path):
    def boom(*args, **kwargs):
        raise AssertionError("a process was started")

    monkeypatch.setattr(command_runner, "_run_process", boom)
    response = run_cli_command(["auditex", "run", "--out", "x\0y"], cwd=str(tmp_path))
    assert response["error_class"] == "invalid_argument"
