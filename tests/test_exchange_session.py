from __future__ import annotations

import shutil
import subprocess
from types import SimpleNamespace

import pytest

from azure_tenant_audit.adapters.powershell_graph import PowerShellGraphAdapter
from azure_tenant_audit.collectors.exchange_policy import (
    EXCHANGE_ONLINE_SCOPE,
    IPPS_OPERATIONS,
    ExchangePolicyCollector,
    _exchange_session,
)


class _Client:
    def __init__(self, token: str | None, domains: list[dict]) -> None:
        self.token = token
        self.domains = domains
        self.scopes: list[str] = []

    def app_token_for(self, scope: str) -> str | None:
        self.scopes.append(scope)
        return self.token

    def get_all(self, path: str, params=None):  # noqa: ANN001
        assert path == "/domains"
        return self.domains


def test_exchange_session_uses_initial_domain_and_exchange_scope() -> None:
    client = _Client("token-value", [{"id": "halcyon.example", "isInitial": False}, {"id": "halcyon.onmicrosoft.com", "isInitial": True}])

    session = _exchange_session(client, None)

    assert session == {"kind": "exchange_online", "access_token": "token-value", "organization": "halcyon.onmicrosoft.com"}
    assert client.scopes == [EXCHANGE_ONLINE_SCOPE]


def test_exchange_session_absent_without_app_token() -> None:
    assert _exchange_session(_Client(None, []), None) == {"kind": "none"}
    assert _exchange_session(object(), None) == {"kind": "none"}


def _capture_run(monkeypatch, stdout: str = "[]", stderr: str = "", returncode: int = 0):  # noqa: ANN001
    calls: list[dict] = []

    def fake_run(argv, **kwargs):  # noqa: ANN001
        calls.append({"argv": argv, "env": kwargs.get("env") or {}})
        return SimpleNamespace(returncode=returncode, stdout=stdout, stderr=stderr)

    monkeypatch.setattr("azure_tenant_audit.adapters.powershell_graph.shutil.which", lambda name: "/usr/bin/pwsh")
    monkeypatch.setattr(subprocess, "run", fake_run)

    def bounded_run(argv, **kwargs):
        result = fake_run(argv, **kwargs)
        encoded = result.stdout.encode("utf-8")
        return SimpleNamespace(returncode=result.returncode, stdout=encoded, stderr=result.stderr,
                               stdout_total=len(encoded), stderr_total=len(result.stderr.encode("utf-8")),
                               overflow=False, timed_out=False, duration_ms=0, pid=0)

    monkeypatch.setattr("azure_tenant_audit.adapters.powershell_graph._run_bounded", bounded_run)
    monkeypatch.setattr(subprocess, "Popen", lambda *args, **kwargs: pytest.fail("Unexpected native process in session fixture"))
    return calls


def test_session_token_travels_in_environment_not_argv(monkeypatch) -> None:  # noqa: ANN001
    calls = _capture_run(monkeypatch, stdout='[{"Name": "Default"}]')
    session = {"kind": "exchange_online", "access_token": "secret-token", "organization": "halcyon.onmicrosoft.com"}

    result = PowerShellGraphAdapter().run("Get-RemoteDomain | Select-Object Name", session=session)

    assert result["value"] == [{"Name": "Default"}]
    script = calls[0]["argv"][-1]
    assert "Connect-ExchangeOnline -AccessToken $env:AUDITEX_EXO_ACCESS_TOKEN -Organization 'halcyon.onmicrosoft.com'" in script
    assert "secret-token" not in " ".join(calls[0]["argv"])
    assert calls[0]["env"]["AUDITEX_EXO_ACCESS_TOKEN"] == "secret-token"


def test_untrusted_organization_is_never_interpolated(monkeypatch) -> None:  # noqa: ANN001
    calls = _capture_run(monkeypatch)
    session = {"kind": "exchange_online", "access_token": "t", "organization": "x.onmicrosoft.com'; Remove-Item -Recurse /"}

    events: list[tuple] = []
    result = PowerShellGraphAdapter().run("Get-RemoteDomain", session=session, log_event=lambda *event: events.append(event))

    # Without a session no cmdlet can answer, so no process starts at all.
    assert calls == []
    assert result["error"] == result["error_class"] == "session_not_connected"
    assert [event[0] for event in events] == ["command.failed"]


def test_missing_session_is_labelled_not_command_not_found(monkeypatch) -> None:  # noqa: ANN001
    _capture_run(monkeypatch, stdout="", stderr="Get-TransportRule: The term 'Get-TransportRule' is not recognized", returncode=1)

    without_session = PowerShellGraphAdapter().run("Get-TransportRule", session={"kind": "none"})
    plain = PowerShellGraphAdapter().run("Get-Unknown")

    assert without_session["error_class"] == "session_not_connected"
    assert plain["error_class"] == "command_not_found"


def test_a_client_without_a_certificate_cannot_construct_an_exchange_session(monkeypatch):
    from azure_tenant_audit.config import AuthConfig
    from azure_tenant_audit.graph import GraphClient

    client = GraphClient(AuthConfig(tenant_id="constructed", client_id="constructed"), _token="constructed")
    monkeypatch.setattr(client, "get_all", lambda *args, **kwargs: pytest.fail("No domain request without an app token"))
    assert _exchange_session(client, None) == {"kind": "none"}


_LIST_COMMANDS = [(name, command) for name, command in ExchangePolicyCollector.command_collectors
                  if command.startswith(',@(')]


@pytest.mark.parametrize('name,command', _LIST_COMMANDS, ids=[name for name, _ in _LIST_COMMANDS])
@pytest.mark.parametrize('stdout', ['', '[]'])
def test_empty_exchange_lists_through_real_adapter(monkeypatch, name, command, stdout):
    calls = _capture_run(monkeypatch, stdout=stdout)
    result = PowerShellGraphAdapter().run(command)
    assert result['value'] == [] and 'error' not in result
    assert command in calls[0]['argv'][-1]
    assert "$ErrorActionPreference = 'Stop'" in calls[0]['argv'][-1]


@pytest.mark.parametrize('name,command', _LIST_COMMANDS, ids=[name for name, _ in _LIST_COMMANDS])
@pytest.mark.parametrize('returncode,stderr', [(1, ''), (0, 'Access denied'), (0, 'Get-Read: constructed read error')])
def test_empty_failed_exchange_lists_stay_failures(monkeypatch, name, command, returncode, stderr):
    _capture_run(monkeypatch, stdout='', stderr=stderr, returncode=returncode)
    result = PowerShellGraphAdapter().run(command)
    assert result['error_class'] in {'command_error', 'command_not_authenticated'}
    assert 'value' not in result


_REQUIRED_ANSWERS = {'adminAuditLogConfig', 'organizationAuditConfig', 'mailboxAuditBypass',
                     'transportConfig', 'casMailboxSmtpAuth', 'acceptedDomains', 'remoteDomains',
                     'sharingPolicy', 'malwareFilterPolicy', 'atpPolicyForO365',
                     'antiPhishPolicies', 'hostedContentFilterPolicies', 'hostedConnectionFilterPolicy',
                     'dlpLicense'}


def test_only_legitimately_empty_exchange_collections_are_wrapped():
    for name, command in ExchangePolicyCollector.command_collectors:
        assert command.startswith(',@(') == (name not in _REQUIRED_ANSWERS)


@pytest.mark.parametrize('name', sorted(_REQUIRED_ANSWERS))
def test_empty_required_answer_is_still_an_error(monkeypatch, name):
    _capture_run(monkeypatch, stdout='')
    command = dict(ExchangePolicyCollector.command_collectors)[name]
    assert PowerShellGraphAdapter().run(command)['error_class'] == 'command_output_empty'


@pytest.mark.parametrize('wrapped', [False, True])
def test_exit_zero_json_with_stderr_warning_preserves_exchange_evidence(monkeypatch, wrapped):
    command = 'Get-InboundConnector | Select-Object Name'
    if wrapped:
        command = f',@({command})'
    _capture_run(monkeypatch, stdout='[{"Name":"constructed"}]', stderr='constructed warning')
    assert PowerShellGraphAdapter().run(command)['value'] == [{'Name': 'constructed'}]


@pytest.mark.parametrize('list_stdout,stderr', [('', ''), ('[]', ''), ('[]', 'constructed warning')])
def test_real_adapter_empty_lists_keep_exchange_collector_ok(monkeypatch, list_stdout, stderr):
    required_commands = {command for _, command in ExchangePolicyCollector.command_collectors
                         if not command.startswith(',@(')}
    calls = []

    def completed(argv, **kwargs):
        calls.append(argv[-1])
        stdout = '{"Count":0}' if any(command in argv[-1] for command in required_commands) else list_stdout
        if 'Get-AntiPhishPolicy' in argv[-1]:
            stdout = '[{"Identity":"Default","IsDefault":true,"Enabled":true,"TargetedUsersToProtect":[]}]'
        return SimpleNamespace(returncode=0, stdout=stdout, stderr=stderr)

    def bounded_completed(argv, **kwargs):
        result = completed(argv, **kwargs)
        encoded = result.stdout.encode('utf-8')
        return SimpleNamespace(returncode=result.returncode, stdout=encoded, stderr=result.stderr,
                               stdout_total=len(encoded), stderr_total=len(result.stderr.encode('utf-8')),
                               overflow=False, timed_out=False, duration_ms=0, pid=0)

    monkeypatch.setattr('azure_tenant_audit.adapters.powershell_graph.shutil.which', lambda _: '/usr/bin/pwsh')
    monkeypatch.setattr(subprocess, 'run', completed)
    monkeypatch.setattr('azure_tenant_audit.adapters.powershell_graph._run_bounded', bounded_completed)
    monkeypatch.setattr(subprocess, 'Popen', lambda *args, **kwargs: pytest.fail('Unexpected native process in collector fixture'))
    monkeypatch.setattr('azure_tenant_audit.collectors.exchange_policy.get_adapter', lambda _: PowerShellGraphAdapter())
    result = ExchangePolicyCollector().run({'client': _Client(
        'constructed-token', [{'id': 'constructed.onmicrosoft.com', 'isInitial': True}],
    )})
    assert result.status == 'ok'
    assert result.payload['mailboxForwarding']['value'] == []
    assert all(row['status'] == 'ok' or row.get('section_scoped') for row in result.coverage)
    # The Security & Compliance reads open no session without a certificate credential and are never invoked.
    assert len(calls) == len(ExchangePolicyCollector.command_collectors) - len(IPPS_OPERATIONS)


EXCHANGE_SESSION = {"kind": "exchange_online", "access_token": "constructed-token", "organization": "constructed.onmicrosoft.com"}


@pytest.mark.parametrize("name", ["remoteDomains", "antiPhishPolicies"])
def test_a_failed_exchange_connect_is_named_and_keeps_the_original_error(monkeypatch, name) -> None:  # noqa: ANN001
    calls = _capture_run(monkeypatch, stderr="exchange_session_not_opened\nException: Unauthorized", returncode=1)
    command = dict(ExchangePolicyCollector.command_collectors)[name]
    result = PowerShellGraphAdapter().run(command, session=EXCHANGE_SESSION)
    assert result["error_class"] == "session_not_connected"
    assert "catch { [Console]::Error.WriteLine('exchange_session_not_opened'); throw }" in calls[0]["argv"][-1]
    if name == "remoteDomains":
        assert "Unauthorized" in result["stderr"]


class _ScriptedAdapter:
    """Answers each Exchange read with the next error class of ``script`` (None is an empty answer), then with rows."""

    def __init__(self, script: dict[str, str]) -> None:
        self.script = script
        self.names = {command: name for name, command in ExchangePolicyCollector.command_collectors}
        self.started: list[str] = []

    def run(self, command, log_event=None, session=None):  # noqa: ANN001
        name = self.names[command]
        self.started.append(name)
        error = self.script.get(name) or self.script.get("*")
        return {"error": error, "error_class": error} if error else {"value": []}


def _collect_scripted(monkeypatch, script: dict[str, str]):  # noqa: ANN001
    adapter = _ScriptedAdapter(script)
    events: list[tuple] = []
    monkeypatch.setattr("azure_tenant_audit.collectors.exchange_policy.get_adapter", lambda _: adapter)
    result = ExchangePolicyCollector().run({"audit_logger": lambda *event: events.append(event)})
    return adapter.started, {row["name"]: row for row in result.coverage}, [event[0] for event in events], result


@pytest.mark.parametrize("error", ["session_not_connected", "command_timeout"])
def test_two_unanswered_exchange_reads_stop_the_rest(monkeypatch, error) -> None:  # noqa: ANN001
    started, rows, events, result = _collect_scripted(monkeypatch, {"*": error})
    assert started == ["transportRules", "inboundConnectors"]
    assert result.status == "partial"
    later = [row for name, row in rows.items() if name not in {*started, *IPPS_OPERATIONS}]
    assert len(later) == 26
    assert all(row["status"] == "failed" and row["error_class"] == "session_not_connected" for row in later)
    assert events == ["collector.exchange_session.stopped"]


def test_a_single_or_whole_tenant_timeout_does_not_stop_the_exchange_reads(monkeypatch) -> None:  # noqa: ANN001
    script = dict.fromkeys(("inboundConnectors", "mailboxAuditBypass", "malwareFilterPolicy", "casMailboxSmtpAuth"), "command_timeout")
    started, _, events, _ = _collect_scripted(monkeypatch, script)
    assert len(started) == len(ExchangePolicyCollector.command_collectors) - len(IPPS_OPERATIONS)
    assert events == []


def test_coverage_holds_the_measured_time_of_each_exchange_read(monkeypatch) -> None:  # noqa: ANN001
    import time

    class _Slow(_ScriptedAdapter):
        def run(self, command, log_event=None, session=None):  # noqa: ANN001
            time.sleep(0.002)
            return super().run(command)

    monkeypatch.setattr("azure_tenant_audit.collectors.exchange_policy.get_adapter", lambda _: _Slow({}))
    rows = {row["name"]: row for row in ExchangePolicyCollector().run({}).coverage}
    assert all((row["duration_ms"] == 0.0) == (name in IPPS_OPERATIONS) for name, row in rows.items())


@pytest.mark.parametrize("name", ["acceptedDomains", "antiPhishPolicies"])
def test_a_list_that_exchange_cut_is_not_read_as_the_whole_list(monkeypatch, name) -> None:  # noqa: ANN001
    warning = "WARNING: There are more results available than are currently displayed. To view them, increase the value for the ResultSize parameter."
    _capture_run(monkeypatch, stdout='[{"Name": "x"}]', stderr=warning)
    events: list[tuple] = []
    result = PowerShellGraphAdapter().run(dict(ExchangePolicyCollector.command_collectors)[name],
                                          session=EXCHANGE_SESSION, log_event=lambda *event: events.append(event))
    assert (result["error"], result["error_class"]) == ("command_output_cut", "incomplete_evidence")
    assert "value" not in result and events[-1][2]["status"] == "failed"


def test_a_read_that_sets_its_number_of_rows_judges_the_count_itself(monkeypatch) -> None:  # noqa: ANN001
    _capture_run(monkeypatch, stdout='[{"Name": "x"}]', stderr="WARNING: There are more results available")
    command = dict(ExchangePolicyCollector.command_collectors)["mailboxForwarding"]
    assert PowerShellGraphAdapter().run(command, session=EXCHANGE_SESSION)["value"] == [{"Name": "x"}]


def test_warnings_leave_stdout_before_the_json_is_read(monkeypatch) -> None:  # noqa: ANN001
    """A pwsh child writes its warning stream to stdout; the script sends it to stderr around the whole pipeline."""
    calls = _capture_run(monkeypatch, stdout="[]")
    PowerShellGraphAdapter().run(",@(Get-InboundConnector | Select-Object Name)", session=EXCHANGE_SESSION)
    script = calls[0]["argv"][-1]
    body, _, tail = script.partition(" 3>&1 6>$null | ")
    assert body.index("& { ") < body.index("Connect-ExchangeOnline") < body.index("Get-InboundConnector")
    assert "WarningRecord" in tail and "[Console]::Error.WriteLine" in tail


@pytest.mark.skipif(shutil.which("pwsh") is None, reason="PowerShell 7 is not installed")
def test_a_real_warning_does_not_cost_the_read(monkeypatch) -> None:  # noqa: ANN001
    prelude = "function Get-Constructed { Write-Warning 'constructed warning'; Write-Host 'note'; [pscustomobject]@{ Name = 'x' } }; "
    monkeypatch.setattr(PowerShellGraphAdapter, "_session_prelude", staticmethod(lambda session, env: prelude))
    events: list[tuple] = []
    result = PowerShellGraphAdapter().run(",@(Get-Constructed)", log_event=lambda *event: events.append(event))
    assert result["value"] == [{"Name": "x"}]
    assert events[-1][2]["stderr_bytes"] > 0


@pytest.mark.parametrize("name,sampled", [("dlpCompliancePolicies", False), ("dlpComplianceRules", False),
                                         ("safeLinksRules", False), ("atpBuiltInProtectionRules", False),
                                         ("transportConfig", True)])
def test_reads_that_name_recipients_leave_no_sample_in_the_log(monkeypatch, name, sampled) -> None:  # noqa: ANN001
    _capture_run(monkeypatch, stdout='[{"Name": "Planted Person"}]')
    events: list[tuple] = []
    PowerShellGraphAdapter().run(dict(ExchangePolicyCollector.command_collectors)[name],
                                 log_event=lambda *event: events.append(event))
    details = events[-1][2]
    assert details["stdout_bytes"] > 0
    assert ("stdout_sample" in details) is sampled
    assert ("Planted Person" in str(events)) is sampled


@pytest.mark.parametrize(("answer", "error_class"), [
    ("refused", "insufficient_permissions"), ([{"id": "halcyon.example", "isInitial": False}], "incomplete_evidence"),
])
def test_a_missing_initial_domain_is_a_coverage_row_of_its_own(monkeypatch, answer, error_class) -> None:  # noqa: ANN001
    from azure_tenant_audit.diagnostics import build_diagnostics, load_permission_hints
    from azure_tenant_audit.graph import GraphError

    class Client(_Client):
        auth = SimpleNamespace(certificate=object())

        def get_all(self, path: str, params=None):  # noqa: ANN001
            if answer == "refused":
                raise GraphError("Insufficient privileges to complete the operation.", status=403,
                                 error_code="Authorization_RequestDenied")
            return answer

    _capture_run(monkeypatch, stderr="Get-TransportRule: The term 'Get-TransportRule' is not recognized", returncode=1)
    # Both sessions ask for the domain; the row is written once.
    monkeypatch.setattr("azure_tenant_audit.collectors.exchange_policy.compliance_certificate_token", lambda token: True)
    result = ExchangePolicyCollector().run({"client": Client("token-value", [])})

    assert result.status == "partial"
    (row,) = [row for row in result.coverage if row["type"] == "graph"]
    assert (row["name"], row["endpoint"], row["status"], row["error_class"]) == (
        "initialDomain", "/domains", "failed", error_class)
    diagnostics = build_diagnostics([{"name": "exchange_policy", "status": "partial"}], result.coverage,
                                    load_permission_hints("configs/collector-permissions.json"), "global-reader")
    (blocker,) = [item for item in diagnostics if item["item"] == "initialDomain"]
    assert blocker["recommendations"]["required_graph_scopes"] == ["Directory.Read.All"]


def test_the_graph_permission_of_the_session_does_not_make_the_exchange_reads_look_proven() -> None:
    from azure_tenant_audit.config import CollectorConfig
    from azure_tenant_audit.diagnostics import load_permission_hints
    from azure_tenant_audit.run import build_capability_matrix_rows

    def row(*app_roles: str) -> dict:
        return build_capability_matrix_rows(
            auth_context={"token_claims": {"app_roles": list(app_roles)}}, selected_collectors=["exchange_policy"],
            auditor_profile="global-reader", collector_config=CollectorConfig.from_path("configs/collector-definitions.json"),
            permission_hints=load_permission_hints("configs/collector-permissions.json"))[0]

    granted, refused = row("Directory.Read.All"), row()
    assert (granted["status"], granted["reason"]) == ("supported_effective_role", "command_toolchain_required")
    assert (refused["status"], refused["missing_permissions"]) == ("blocked_by_scope", ["Directory.Read.All"])
