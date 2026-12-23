from __future__ import annotations

import json

import pytest
from support import FakeDoctorToolchain

from auditex import bootstrap
from auditex import cli as auditex_cli


def test_build_doctor_report_includes_versions_and_readiness_split(monkeypatch) -> None:
    FakeDoctorToolchain(blocked_tools={"pwsh"}).install(monkeypatch, bootstrap)

    report = bootstrap.build_doctor_report()

    assert report["system"]["package_manager"] == "brew"
    assert report["python"]["version"] == "Python 3.13.2"
    # DEC-107: no sign-in tool or sign-in state is checked; only PowerShell and the Exchange module.
    assert set(report["tools"]) == {"pwsh"}
    assert "auth" not in report
    assert report["readiness"]["core_ready"] is True
    assert report["readiness"]["core_missing"] == []
    assert report["readiness"]["exchange_ready"] is False
    assert report["readiness"]["exchange_missing"] == ["pwsh"]
    assert report["readiness"]["pwsh_ready"] is False
    assert report["readiness"]["pwsh_missing"] == ["pwsh"]


def test_format_doctor_report_explains_missing_packs() -> None:
    report = {
        "system": {"os": "Darwin", "machine": "arm64", "package_manager": "manual"},
        "python": {"status": "blocked", "path": None, "version": None, "error": "missing"},
        "venv": {"status": "blocked", "path": "/tmp/.venv", "python_path": "/tmp/.venv/bin/python"},
        "tools": {
            "pwsh": {"status": "blocked", "path": None, "version": None, "error": "command_not_found"},
        },
        "exchange_module": {"status": "blocked"},
        "readiness": {
            "core_missing": ["python", "venv"],
            "exchange_missing": ["pwsh", "exchange_online_module"],
            "pwsh_missing": ["pwsh"],
        },
    }

    text = bootstrap.format_doctor_report(report)

    assert "Core ready: no (need python, venv)" in text
    assert "Exchange module: blocked" in text
    assert "Exchange ready: no (need pwsh, exchange_online_module)" in text
    assert "Pwsh ready: no (need pwsh)" in text
    for removed in ("Azure CLI", "Azure auth", "m365", "Node", "npm"):
        assert removed not in text


def test_auditex_setup_dispatches_to_bootstrap(monkeypatch) -> None:
    called = {}

    def _fake_run_setup(*, with_exchange: bool = False, with_pwsh: bool = False, with_mcp: bool = False) -> int:
        called["with_exchange"] = with_exchange
        called["with_pwsh"] = with_pwsh
        called["with_mcp"] = with_mcp
        return 0

    monkeypatch.setattr("auditex.cli.run_setup", _fake_run_setup)

    rc = auditex_cli.main(["setup", "--exchange", "--pwsh", "--mcp"])

    assert rc == 0
    assert called == {"with_exchange": True, "with_pwsh": True, "with_mcp": True}


def test_auditex_doctor_prints_json(monkeypatch, capsys) -> None:
    monkeypatch.setattr(
        "auditex.cli.print_doctor_report",
        lambda json_output=False: print(json.dumps({"json": json_output})) or 0,
    )

    rc = auditex_cli.main(["doctor", "--json"])

    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["json"] is True


def test_auditex_guided_run_dispatches(monkeypatch) -> None:
    called = {}

    def _fake_run_guided(args) -> int:  # noqa: ANN001
        called["tenant_id"] = args.tenant_id
        return 0

    monkeypatch.setattr("auditex.cli.run_guided", _fake_run_guided)

    rc = auditex_cli.main(["guided-run", "--tenant-id", "contoso.onmicrosoft.com", "--non-interactive"])

    assert rc == 0
    assert called["tenant_id"] == "contoso.onmicrosoft.com"


def test_build_doctor_report_marks_exchange_not_ready_without_module(monkeypatch) -> None:
    toolchain = FakeDoctorToolchain(exchange_auth={"status": "blocked", "error": "module_not_found"})
    toolchain.install(monkeypatch, bootstrap)

    report = bootstrap.build_doctor_report()

    assert report["readiness"]["exchange_ready"] is False
    assert report["readiness"]["exchange_missing"] == ["exchange_online_module"]


def test_build_doctor_report_never_needs_a_sign_in_tool(monkeypatch) -> None:
    FakeDoctorToolchain(blocked_tools={"az", "m365", "node", "npm"}).install(monkeypatch, bootstrap)

    report = bootstrap.build_doctor_report()

    assert report["readiness"]["core_ready"] is True
    assert report["readiness"]["core_missing"] == []
    assert report["readiness"]["exchange_ready"] is True


def test_exchange_doctor_reports_advice_without_affecting_readiness(monkeypatch):
    from types import SimpleNamespace

    from auditex import auth_runtime

    FakeDoctorToolchain().install(monkeypatch, bootstrap)
    monkeypatch.setattr(auth_runtime.shutil, 'which', lambda _: '/usr/bin/pwsh')
    commands = []
    def run(command, **kwargs):
        commands.append(command)
        return SimpleNamespace(returncode=0, stdout=json.dumps({
            'Name': 'ExchangeOnlineManagement', 'Version': '3.10.1', 'PowerShellVersion': '7.4.0',
        }), stderr='')
    monkeypatch.setattr(auth_runtime.subprocess, 'run', run)
    monkeypatch.setattr(bootstrap, 'exchange_module_status', auth_runtime.exchange_module_status)
    report = bootstrap.build_doctor_report()
    assert report['exchange_module']['module_version'] == '3.10.1'
    assert report['exchange_module']['powershell_version'] == '7.4.0'
    assert report['exchange_module']['advice'] == 'powershell_upgrade'
    assert report['readiness']['exchange_ready'] is True
    assert 'PowerShell 7.6' in bootstrap.format_doctor_report(report)
    assert 'Sort-Object Version -Descending' in commands[0][-1]
    assert 'Install-Module' not in commands[0][-1] and 'Update-Module' not in commands[0][-1]


def _venv(tmp_path, monkeypatch, *, python: str | None, activate: bool = True) -> dict:
    folder = tmp_path / ".venv" / "bin"
    folder.mkdir(parents=True)
    if python is not None:
        (folder / "python").write_text(python, encoding="utf-8")
        (folder / "python").chmod(0o755)
    if activate:
        (folder / "activate").write_text("", encoding="utf-8")
    monkeypatch.setattr(bootstrap, "is_source_checkout", lambda: True)
    monkeypatch.setattr(bootstrap, "DEFAULT_VENV_DIR", tmp_path / ".venv")
    return bootstrap._venv_status()


@pytest.mark.parametrize(("python", "activate", "status", "error"), [
    ("#!/bin/sh\necho Python 3.12.3\n", True, "supported", None),
    ("#!/bin/sh\necho Python 3.12.3\n", False, "blocked", "venv_incomplete"),
    ("#!/bin/sh\necho Python 3.10.1\n", True, "blocked", "python_too_old"),
    ("#!/bin/sh\nexit 1\n", True, "blocked", "version_check_failed"),
    ("#!/nonexistent/python\n", True, "blocked", "command_not_found"),
    (None, True, "blocked", "venv_python_missing"),
])
def test_doctor_calls_a_venv_ready_only_when_it_is_complete_and_its_python_runs(
        tmp_path, monkeypatch, python, activate, status, error) -> None:
    venv = _venv(tmp_path, monkeypatch, python=python, activate=activate)
    assert (venv["status"], venv["error"]) == (status, error)


def test_the_manual_steps_name_the_module_version_that_set_up_installs(monkeypatch, capsys) -> None:
    script = bootstrap.BOOTSTRAP_SCRIPT.read_text(encoding="utf-8")
    assert f'EXCHANGE_MODULE_VERSION="{bootstrap.EXCHANGE_MODULE_VERSION}"' in script
    monkeypatch.setattr(bootstrap, "is_source_checkout", lambda: False)
    assert bootstrap.run_setup() == 0
    assert f"ExchangeOnlineManagement {bootstrap.EXCHANGE_MODULE_VERSION} from PSGallery" in capsys.readouterr().out
