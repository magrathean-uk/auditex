"""R020/R044: a successful PowerShell read whose JSON rows name 'unauthorized' or 'not recognized' is not a failure."""
from __future__ import annotations

import json
import subprocess
from types import SimpleNamespace

import pytest

from azure_tenant_audit.adapters import powershell_graph as pg
from azure_tenant_audit.collectors.exchange_policy import ExchangePolicyCollector

ROWS = [
    {"Name": "Block unauthorized external sharing", "Disabled": False, "Mode": "Enable"},
    {"Name": "Access denied notice", "Disabled": False, "Mode": "Enable"},
    {"Name": "Sender not recognized warning", "Disabled": True, "Mode": "Enable"},
]


@pytest.fixture
def pwsh(monkeypatch):
    monkeypatch.setattr(pg.shutil, "which", lambda name: "synthetic-pwsh" if name == "pwsh" else None)


@pytest.fixture
def parses(monkeypatch):
    calls = []

    def loads(text):
        calls.append(text)
        return json.loads(text)

    monkeypatch.setattr(pg, "json", SimpleNamespace(loads=loads, JSONDecodeError=json.JSONDecodeError))
    return calls


@pytest.mark.parametrize(
    "command",
    [",@(Get-DlpComplianceRule | Select-Object Name,Disabled,Mode)", ",@(Get-TransportRule | Select-Object Name,State)"],
)
def test_successful_json_naming_refusal_words_is_read(monkeypatch, pwsh, parses, command) -> None:
    stdout = json.dumps(ROWS)
    monkeypatch.setattr(
        pg.subprocess, "run",
        lambda *a, **k: subprocess.CompletedProcess(a[0], 0, stdout=stdout, stderr=""),
    )
    result = pg.PowerShellGraphAdapter().run(command)
    assert "error" not in result, result
    assert [row["Name"] for row in result["value"]] == [row["Name"] for row in ROWS]
    assert parses == [stdout]


@pytest.mark.parametrize(("stdout", "value"), [("false", [False]), ("0", [0]), ('""', [""]), ("null", None), ("[]", [])])
def test_zero_exit_falsey_json_keeps_its_shape(monkeypatch, pwsh, parses, stdout, value) -> None:
    command = "Get-AcceptedDomain"
    adapter = pg.PowerShellGraphAdapter()

    def run(argv, **kwargs):
        assert argv == [
            "synthetic-pwsh", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command",
            adapter._prepared("", adapter._json_pipeline(command)),
        ]
        return subprocess.CompletedProcess(argv, 0, stdout=stdout, stderr="")

    monkeypatch.setattr(pg.subprocess, "run", run)
    result = adapter.run(command)
    assert result == ({"command": command} if value is None else {"value": value, "command": command})
    assert parses == [stdout]


def test_a_nonzero_exit_naming_auth_is_still_unauthenticated(monkeypatch, pwsh) -> None:
    monkeypatch.setattr(
        pg.subprocess, "run",
        lambda *a, **k: subprocess.CompletedProcess(a[0], 1, stdout="", stderr="Unauthorized: access denied"),
    )
    result = pg.PowerShellGraphAdapter().run(",@(Get-TransportRule | Select-Object Name,State)")
    assert result["error_class"] == "command_not_authenticated"


@pytest.mark.parametrize(("stderr", "error_class"), [
    ("", None), ("The term Get-AntiPhishPolicy is not recognized", "command_not_found"),
])
def test_sensitive_read_classifies_stderr_and_parses_once(monkeypatch, pwsh, parses, stderr, error_class) -> None:
    row = {"Identity": "Block unauthorized senders", "Name": "Block unauthorized senders", "IsDefault": False,
           "Enabled": True, "EnableTargetedUserProtection": False, "TargetedUserProtectionAction": "NoAction",
           "TargetedUsersToProtect": []}
    data = json.dumps([row]).encode()
    command = dict(ExchangePolicyCollector.command_collectors)["antiPhishPolicies"]
    adapter = pg.PowerShellGraphAdapter()

    def bounded(argv, **kwargs):
        assert argv == [
            "synthetic-pwsh", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command",
            adapter._prepared("", adapter._json_pipeline(command)),
        ]
        return SimpleNamespace(stdout=bytearray(data), stderr=stderr, returncode=0, timed_out=False, overflow=False,
                               stdout_total=len(data), stderr_total=len(stderr), duration_ms=1)

    monkeypatch.setattr(pg, "_run_bounded", bounded)
    result = adapter.run(command)
    assert result.get("error_class") == error_class
    assert parses == [data.decode()]
    assert not {"stdout", "stderr", "stdout_sample"}.intersection(result)


def test_zero_exit_json_with_a_refusal_on_stderr_is_still_unauthenticated(monkeypatch, pwsh) -> None:
    monkeypatch.setattr(
        pg.subprocess, "run",
        lambda *a, **k: subprocess.CompletedProcess(a[0], 0, stdout=json.dumps(ROWS), stderr="Access denied"),
    )
    result = pg.PowerShellGraphAdapter().run(",@(Get-TransportRule | Select-Object Name,State)")
    assert result["error_class"] == "command_not_authenticated"
