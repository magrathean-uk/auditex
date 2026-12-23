"""Named-tenant guards: the az seeders must refuse to write outside the configured lab tenant."""
from __future__ import annotations

import base64
import importlib.util
import json
import shutil
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
import requests

ROOT = Path(__file__).resolve().parents[1]
LAB_TENANT = "11111111-1111-1111-1111-111111111111"
OTHER_TENANT = "99999999-9999-9999-9999-999999999999"
ZERO_TENANT = "00000000-0000-0000-0000-000000000000"


def load_module(path: Path):
    spec = importlib.util.spec_from_file_location(path.stem.replace("-", "_"), path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def fake_jwt(tid: str) -> str:
    def part(obj: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")

    return f"{part({'alg': 'none'})}.{part({'tid': tid, 'appid': 'lab'})}.sig"


class FakeResponse:
    def __init__(self, status: int, body: dict) -> None:
        self.status_code = status
        self.ok = 200 <= status < 300
        self._body = body
        self.text = json.dumps(body)
        self.headers: dict = {}

    def json(self) -> dict:
        return self._body


class RecordingGraph:
    def __init__(self, org_id: str) -> None:
        self.org_id = org_id
        self.calls: list[tuple[str, str]] = []

    def __call__(self, session, method, url, json=None, timeout=None, **_):  # noqa: A002
        self.calls.append((method.upper(), url))
        if method.upper() == "GET":
            if "/organization" in url:
                return FakeResponse(200, {"value": [{"id": self.org_id}]})
            return FakeResponse(200, {"value": []})
        return FakeResponse(201, {"id": "22222222-2222-2222-2222-222222222222"})

    @property
    def writes(self) -> list[tuple[str, str]]:
        return [call for call in self.calls if call[0] != "GET"]


def lab_config(tmp_path: Path, tenant_id: str) -> Path:
    cfg = json.loads((ROOT / "config.example.json").read_text(encoding="utf-8"))
    cfg["tenant"]["tenantId"] = tenant_id
    path = tmp_path / "config.json"
    path.write_text(json.dumps(cfg), encoding="utf-8")
    return path


@pytest.fixture
def graph(monkeypatch):
    def install(org_id: str) -> RecordingGraph:
        recorder = RecordingGraph(org_id)
        monkeypatch.setattr(requests.Session, "request", lambda session, *a, **k: recorder(session, *a, **k))
        return recorder

    return install


@pytest.fixture
def az_calls(monkeypatch):
    """Record every subprocess argv; answer `az account get-access-token` with a token for the requested tenant."""
    calls: list[list[str]] = []

    def fake_run(argv, *args, **kwargs):
        calls.append(list(argv))
        if argv[:3] == ["az", "account", "get-access-token"]:
            tenant = argv[argv.index("--tenant") + 1] if "--tenant" in argv else OTHER_TENANT
            return SimpleNamespace(returncode=0, stdout=fake_jwt(tenant) + "\n", stderr="")
        return SimpleNamespace(returncode=1, stdout="", stderr="")

    monkeypatch.delenv("AZURE_ACCESS_TOKEN", raising=False)
    import subprocess

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr(shutil, "which", lambda name: None)
    return calls


SEEDERS = {
    "identity": ("identity_seed_az.py", [], "identity-seed-az-manifest.json"),
    "workload": ("seed-workload-az.py", ["--steps", "licenses,teams,intune,security"], "workload-seed-az-manifest.json"),
}


def run_seeder(kind: str, config: Path) -> tuple[int, dict | None]:
    script, extra, manifest_name = SEEDERS[kind]
    module = load_module(ROOT / "scripts" / script)
    result = module.main(["--config", str(config), "--run-name", "guard", *extra])
    manifest_path = config.parent / "runs" / "guard" / manifest_name
    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else None
    return result, manifest


@pytest.mark.parametrize("kind", sorted(SEEDERS))
def test_env_token_from_other_tenant_stops_before_any_write(kind, tmp_path, monkeypatch, graph, az_calls):
    monkeypatch.setenv("AZURE_ACCESS_TOKEN", fake_jwt(OTHER_TENANT))
    recorder = graph(LAB_TENANT)
    result, manifest = run_seeder(kind, lab_config(tmp_path, LAB_TENANT))
    assert result != 0
    assert recorder.writes == []
    assert manifest is not None and manifest.get("error") == "tenant_mismatch"


@pytest.mark.parametrize("kind", sorted(SEEDERS))
def test_organization_of_other_tenant_stops_before_any_write(kind, tmp_path, monkeypatch, graph, az_calls):
    monkeypatch.setenv("AZURE_ACCESS_TOKEN", fake_jwt(LAB_TENANT))
    recorder = graph(OTHER_TENANT)
    result, manifest = run_seeder(kind, lab_config(tmp_path, LAB_TENANT))
    assert result != 0
    assert recorder.writes == []
    assert manifest is not None and manifest.get("error") == "tenant_mismatch"


@pytest.mark.parametrize("kind", sorted(SEEDERS))
def test_azure_cli_token_is_requested_for_the_named_tenant(kind, tmp_path, graph, az_calls):
    recorder = graph(LAB_TENANT)
    result, _ = run_seeder(kind, lab_config(tmp_path, LAB_TENANT))
    token_calls = [argv for argv in az_calls if argv[:3] == ["az", "account", "get-access-token"]]
    assert token_calls, "expected an az token request"
    assert all(argv[argv.index("--tenant") + 1] == LAB_TENANT for argv in token_calls if "--tenant" in argv)
    assert all("--tenant" in argv for argv in token_calls)
    # The fake tenant has no groups, so the workload seeder refuses its Conditional Access policies and says so.
    assert result == (1 if kind == "workload" else 0)
    assert not [url for _, url in recorder.writes if "conditionalAccess" in url]
    assert recorder.writes, "a matching tenant should proceed to seeding"


@pytest.mark.parametrize("kind", sorted(SEEDERS))
@pytest.mark.parametrize("tenant_id", [ZERO_TENANT, "", "not-a-guid", "organizations"])
def test_placeholder_or_invalid_tenant_id_is_rejected_before_auth(kind, tenant_id, tmp_path, monkeypatch, graph, az_calls):
    monkeypatch.setenv("AZURE_ACCESS_TOKEN", fake_jwt(tenant_id or OTHER_TENANT))
    recorder = graph(tenant_id or OTHER_TENANT)
    result, manifest = run_seeder(kind, lab_config(tmp_path, tenant_id))
    assert result != 0
    assert recorder.calls == []
    assert [argv for argv in az_calls if argv[:1] == ["az"]] == []
    assert manifest is not None and manifest.get("error") == "tenant_id_required"


@pytest.mark.parametrize("kind", sorted(SEEDERS))
def test_dry_run_with_placeholder_tenant_still_plans(kind, tmp_path, graph, az_calls):
    recorder = graph(OTHER_TENANT)
    script, extra, _ = SEEDERS[kind]
    module = load_module(ROOT / "scripts" / script)
    config = lab_config(tmp_path, ZERO_TENANT)
    assert module.main(["--config", str(config), "--run-name", "guard", "--dry-run", *extra]) == 0
    assert recorder.calls == []


PWSH_DRIVER = r"""
$ErrorActionPreference = "Stop"
. (Join-Path $env:KIT_SCRIPTS "00-shared.ps1") -ConfigPath $env:KIT_CONFIG
$global:Events = @()
function Write-BootstrapEvent { param($Message, $Status, $Details, $Step) $global:Events += (@{ message = $Message; details = $Details } | ConvertTo-Json -Compress -Depth 5) }
# Microsoft.Graph.Authentication 2.x: -AccessToken is a SecureString and Select-MgProfile no longer exists.
function Connect-MgGraph {
  param([SecureString]$AccessToken, [string]$TenantId, [string]$ClientId, [string]$CertificateThumbprint, [switch]$NoWelcome)
  $global:GraphTokenType = if ($AccessToken) { $AccessToken.GetType().Name } else { "" }
}
$global:GraphTokenType = ""
function az { $global:AzCalls += ,($args -join " "); "fake-token" }
function Invoke-MgGraphRequest {
  param($Method, $Uri, $OutputType, $ErrorAction)
  if ($Uri -like "*/me*") {
    if ($env:ME_FAILS) { throw "Response status code does not indicate success: Forbidden." }
    return [pscustomobject]@{ userPrincipalName = "operator@lab.example" }
  }
  if ($env:ORG_FAILS) { throw "Response status code does not indicate success: Forbidden (Forbidden). {`"error`":{`"message`":`"denied for $($env:ORG_FAILS)`"}}" }
  return [pscustomobject]@{ value = @([pscustomobject]@{ id = $env:ORG_ID; displayName = "Org" }) }
}
function Get-Module { param([switch]$ListAvailable, $Name) [pscustomobject]@{ Name = $Name } }
function Connect-ExchangeOnline { $global:ExoArgs = ($args | ForEach-Object { "$_" }) -join " " }
function Get-ConnectionInformation { [pscustomobject]@{ TenantID = $env:EXO_TENANT; State = "Connected" } }
function Disconnect-ExchangeOnline { $global:ExoDisconnected = $true }
$global:ExoDisconnected = $false
$global:AzCalls = @()
$global:ExoArgs = ""
$global:BootstrapSession = @{ Config = (Get-Content $env:KIT_CONFIG -Raw | ConvertFrom-Json); Context = @{} }
$result = [ordered]@{ graphError = ""; exchangeError = "" }
try { Connect-BootstrapGraph } catch { $result.graphError = $_.Exception.Message }
try { Connect-BootstrapExchange } catch { $result.exchangeError = $_.Exception.Message }
$result.azCalls = @($global:AzCalls)
$result.graphTokenType = $global:GraphTokenType
$result.exchangeArgs = $global:ExoArgs
$result.exchangeDisconnected = $global:ExoDisconnected
$result.events = @($global:Events)
$result | ConvertTo-Json -Compress
"""


def run_shared_ps1(tmp_path: Path, tenant_id: str, org_id: str, exo_tenant: str | None = None, **flags: str) -> dict:
    import os
    import subprocess

    pwsh = shutil.which("pwsh")
    if not pwsh:
        pytest.skip("pwsh is not installed")
    config = lab_config(tmp_path, tenant_id)
    driver = tmp_path / "driver.ps1"
    driver.write_text(PWSH_DRIVER, encoding="utf-8")
    env = {**os.environ, "KIT_SCRIPTS": str(ROOT / "scripts"), "KIT_CONFIG": str(config), "ORG_ID": org_id,
           "EXO_TENANT": exo_tenant or org_id, "ME_FAILS": "", "ORG_FAILS": "", **flags}
    proc = subprocess.run([pwsh, "-NoProfile", "-NonInteractive", "-File", str(driver)],
                          capture_output=True, text=True, timeout=120, env=env)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    return json.loads(proc.stdout.strip().splitlines()[-1])


def test_powershell_graph_context_refuses_another_tenant(tmp_path):
    result = run_shared_ps1(tmp_path, LAB_TENANT, OTHER_TENANT)
    assert "tenant_mismatch" in result["graphError"]


def test_powershell_graph_token_is_requested_for_the_named_tenant(tmp_path):
    result = run_shared_ps1(tmp_path, LAB_TENANT, LAB_TENANT)
    assert result["graphError"] == ""
    token_calls = [call for call in result["azCalls"] if "get-access-token" in call]
    assert token_calls and all(f"--tenant {LAB_TENANT}" in call for call in token_calls)


def test_powershell_placeholder_tenant_is_refused_before_auth(tmp_path):
    result = run_shared_ps1(tmp_path, ZERO_TENANT, ZERO_TENANT)
    assert "tenant_id_required" in result["graphError"]
    assert not [call for call in result["azCalls"] if "get-access-token" in call]


def test_powershell_exchange_session_in_another_tenant_is_refused(tmp_path):
    result = run_shared_ps1(tmp_path, LAB_TENANT, LAB_TENANT, exo_tenant=OTHER_TENANT)
    assert "tenant_mismatch" in result["exchangeError"]
    assert result["exchangeDisconnected"] is True


def test_powershell_exchange_session_in_the_lab_tenant_is_accepted(tmp_path):
    result = run_shared_ps1(tmp_path, LAB_TENANT, LAB_TENANT)
    assert result["exchangeError"] == ""
    assert result["exchangeDisconnected"] is False


@pytest.mark.parametrize("kind", sorted(SEEDERS))
def test_token_acquisition_failure_is_recorded_as_failed_before_any_write(kind, tmp_path, monkeypatch, graph):
    import subprocess

    def failing_run(argv, *args, **kwargs):
        raise subprocess.CalledProcessError(1, argv, output="", stderr="no sign-in")

    monkeypatch.delenv("AZURE_ACCESS_TOKEN", raising=False)
    monkeypatch.setattr(subprocess, "run", failing_run)
    monkeypatch.setattr(shutil, "which", lambda name: None)
    recorder = graph(LAB_TENANT)
    result, manifest = run_seeder(kind, lab_config(tmp_path, LAB_TENANT))
    assert result != 0
    assert recorder.calls == []
    assert manifest is not None and manifest.get("status") == "failed" and manifest.get("error") == "tenant_check_failed"


@pytest.mark.parametrize("kind", sorted(SEEDERS))
def test_failed_organization_check_never_logs_the_response_body(kind, tmp_path, monkeypatch, az_calls, capsys):
    marker = "synthetic.principal@other.example"

    def forbidden(session, method, url, json=None, timeout=None, **_):  # noqa: A002
        return FakeResponse(403, {"error": {"code": "Forbidden", "message": f"denied for {marker}"}})

    monkeypatch.setattr(requests.Session, "request", forbidden)
    monkeypatch.setenv("AZURE_ACCESS_TOKEN", fake_jwt(LAB_TENANT))
    config = lab_config(tmp_path, LAB_TENANT)
    result, manifest = run_seeder(kind, config)
    assert result != 0
    assert manifest is not None and manifest.get("error") == "tenant_check_failed"
    captured = capsys.readouterr()
    assert marker not in captured.out + captured.err
    for path in (config.parent / "runs").rglob("*"):
        if path.is_file():
            assert marker not in path.read_text(encoding="utf-8", errors="replace"), path.name


@pytest.mark.parametrize("kind", sorted(SEEDERS))
def test_seeder_rejects_abbreviated_flags(kind, tmp_path, graph, az_calls):
    recorder = graph(LAB_TENANT)
    script, _, _ = SEEDERS[kind]
    module = load_module(ROOT / "scripts" / script)
    with pytest.raises(SystemExit) as exc:
        module.main(["--config", str(lab_config(tmp_path, LAB_TENANT)), "--run-name", "guard", "--dry"])
    assert exc.value.code == 2
    assert recorder.calls == []


def run_verifier(config: Path, *extra: str) -> tuple[int, dict | None]:
    module = load_module(ROOT / "scripts" / "verify-population-az.py")
    run_dir = config.parent / "runs" / "verify"
    result = module.main(["--config", str(config), "--run-name", "verify", "--run-dir", str(run_dir),
                          "--bootstrap-root", str(ROOT), *extra])
    manifest_path = run_dir / "population-verification-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else None
    return result, manifest


def test_verifier_requests_its_token_for_the_named_tenant(tmp_path, graph, az_calls):
    graph(LAB_TENANT)
    run_verifier(lab_config(tmp_path, LAB_TENANT))
    token_calls = [argv for argv in az_calls if argv[:3] == ["az", "account", "get-access-token"]]
    assert token_calls and all("--tenant" in argv and argv[argv.index("--tenant") + 1] == LAB_TENANT for argv in token_calls)


@pytest.mark.parametrize("token_tenant,org_tenant", [(OTHER_TENANT, LAB_TENANT), (LAB_TENANT, OTHER_TENANT)])
def test_verifier_refuses_evidence_from_another_tenant(token_tenant, org_tenant, tmp_path, monkeypatch, graph, az_calls):
    monkeypatch.setenv("AZURE_ACCESS_TOKEN", fake_jwt(token_tenant))
    recorder = graph(org_tenant)
    result, manifest = run_verifier(lab_config(tmp_path, LAB_TENANT))
    assert result != 0
    assert manifest is not None and manifest.get("status") == "failed" and manifest.get("error") == "tenant_mismatch"
    assert [url for _, url in recorder.calls if "/organization" not in url] == []


def test_verifier_refuses_placeholder_tenant_before_any_read(tmp_path, monkeypatch, graph, az_calls):
    monkeypatch.setenv("AZURE_ACCESS_TOKEN", fake_jwt(ZERO_TENANT))
    recorder = graph(ZERO_TENANT)
    result, manifest = run_verifier(lab_config(tmp_path, ZERO_TENANT))
    assert result != 0
    assert recorder.calls == []
    assert manifest is not None and manifest.get("error") == "tenant_id_required"


def test_powershell_graph_connects_with_the_graph_v2_module(tmp_path):
    result = run_shared_ps1(tmp_path, LAB_TENANT, LAB_TENANT)
    assert result["graphError"] == ""
    assert result["graphTokenType"] == "SecureString"


@pytest.mark.parametrize("script", sorted(p.name for p in (ROOT / "scripts").glob("*.ps1")) + ["../run-bootstrap.ps1"])
def test_powershell_bootstrap_scripts_parse(script):
    import subprocess

    pwsh = shutil.which("pwsh")
    if not pwsh:
        pytest.skip("pwsh is not installed")
    path = (ROOT / "scripts" / script).resolve()
    if not path.exists():
        pytest.skip(f"{script} is not in this kit")
    command = (
        "$errors = $null; "
        "[System.Management.Automation.Language.Parser]::ParseFile($env:PS_FILE, [ref]$null, [ref]$errors) | Out-Null; "
        "$errors | ForEach-Object { \"$($_.Extent.StartLineNumber): $($_.Message)\" }"
    )
    proc = subprocess.run([pwsh, "-NoProfile", "-NonInteractive", "-Command", command],
                          capture_output=True, text=True, timeout=120, env={**__import__("os").environ, "PS_FILE": str(path)})
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "", proc.stdout


def test_powershell_ca_policy_lookup_keeps_the_odata_filter_literal():
    text = (ROOT / "scripts" / "08-secure-baseline.ps1").read_text(encoding="utf-8")
    assert "policies?$filter=" not in text
    assert "policies?`$filter=" in text


@pytest.mark.parametrize("kind", sorted(SEEDERS))
@pytest.mark.parametrize("tenant_id", [LAB_TENANT, ZERO_TENANT])
def test_dry_run_never_acquires_a_token(kind, tenant_id, tmp_path, graph, az_calls):
    """A dry run makes no tenant call at all, so it must not take an (unscoped) Azure CLI token either."""
    recorder = graph(OTHER_TENANT)
    script, extra, _ = SEEDERS[kind]
    if kind == "workload":
        extra = ["--steps", "licenses,windows365,teams,intune,security"]
    module = load_module(ROOT / "scripts" / script)
    config = lab_config(tmp_path, tenant_id)
    assert module.main(["--config", str(config), "--run-name", "guard", "--dry-run", *extra]) == 0
    assert [argv for argv in az_calls if argv[:1] == ["az"]] == []
    assert recorder.calls == []


def test_powershell_graph_context_accepts_an_app_session_without_a_user(tmp_path):
    """App-only sessions have no /me; the organisation object has no userPrincipalName under StrictMode."""
    result = run_shared_ps1(tmp_path, LAB_TENANT, LAB_TENANT, ME_FAILS="1")
    assert result["graphError"] == ""


def test_powershell_failed_tenant_check_never_surfaces_the_response_body(tmp_path):
    marker = "synthetic.principal@other.example"
    result = run_shared_ps1(tmp_path, LAB_TENANT, LAB_TENANT, ORG_FAILS=marker)
    assert "tenant_check_failed" in result["graphError"]
    assert marker not in json.dumps(result)


STEP_DRY_RUN_DRIVER = r"""
$ErrorActionPreference = "Stop"
$global:GraphCalls = @()
foreach ($name in @("Get-MgUser", "Get-MgGroup", "Get-MgGroupMember", "Invoke-MgGraphRequest", "Connect-MgGraph",
                    "New-MgUser", "Get-Mailbox", "New-Mailbox", "Connect-ExchangeOnline",
                    "Get-SafeLinksPolicy", "New-SafeLinksPolicy", "Get-SafeAttachmentPolicy", "New-SafeAttachmentPolicy",
                    "Get-AntiPhishPolicy", "New-AntiPhishPolicy")) {
  Set-Item -Path "function:global:$name" -Value ([scriptblock]::Create("`$global:GraphCalls += '$name'; return `$null"))
}
function global:az { $global:GraphCalls += "az"; return $null }
$err = ""
try { & $env:STEP_SCRIPT -ConfigPath $env:KIT_CONFIG -RunName dry -RunDirectory $env:RUN_DIR -DryRun | Out-Null } catch { $err = $_.Exception.Message }
[ordered]@{ error = $err; calls = @($global:GraphCalls) } | ConvertTo-Json -Compress
"""


def test_powershell_exchange_dry_run_makes_no_tenant_call(tmp_path):
    import os
    import subprocess

    pwsh = shutil.which("pwsh")
    if not pwsh:
        pytest.skip("pwsh is not installed")
    driver = tmp_path / "step-driver.ps1"
    driver.write_text(STEP_DRY_RUN_DRIVER, encoding="utf-8")
    env = {**os.environ, "STEP_SCRIPT": str(ROOT / "scripts" / "04-seed-exchange.ps1"),
           "KIT_CONFIG": str(lab_config(tmp_path, LAB_TENANT)), "RUN_DIR": str(tmp_path / "run")}
    proc = subprocess.run([pwsh, "-NoProfile", "-NonInteractive", "-File", str(driver)],
                          capture_output=True, text=True, timeout=120, env=env)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    result = json.loads(proc.stdout.strip().splitlines()[-1])
    assert result["error"] == ""
    assert result["calls"] == []


# ---- what a run may claim about its own result ---------------------------------------------------------------------


class LabGraph:
    """A lab tenant that has every group; `refuse(policy)` decides which Conditional Access policies it takes."""

    def __init__(self, refuse=lambda policy: False) -> None:
        self.refuse, self.patches, self.created = refuse, [], []

    def __call__(self, session, method, url, json=None, timeout=None, **_):  # noqa: A002
        if method == "PATCH":
            self.patches.append(json)
            return FakeResponse(204, {})
        if method == "POST":
            if self.refuse(json):
                return FakeResponse(403, {"error": {"code": "AccessDenied"}})
            self.created.append(json["displayName"])
            return FakeResponse(201, {"id": "new"})
        if "/organization" in url:
            return FakeResponse(200, {"value": [{"id": LAB_TENANT}]})
        if "identitySecurityDefaultsEnforcementPolicy" in url:
            return FakeResponse(200, {"isEnabled": True})
        if "/groups?" in url:
            cfg = load_example_config()
            names = [*cfg["groupNames"].values(), "DG-GUEST-ACCOUNTS", "DG-HIGH-RISK-IT-ADMIN", "SG-RISK-OVERSHARE-01", "MG-RISK-MISSHARE-02"]
            return FakeResponse(200, {"value": [{"id": f"id-{name}", "displayName": name} for name in names]})
        return FakeResponse(200, {"value": []})


def load_example_config() -> dict:
    return json.loads((ROOT / "config.example.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize(("refused", "patches", "action", "status"), [
    (None, [False], "disable-requested", "completed"),
    ("enabledForReportingButNotEnforced", [], "kept", "failed"),
    ("enabled", [False, True], "restored", "failed"),
])
def test_security_defaults_stay_on_unless_an_enforced_policy_replaces_them(
        refused, patches, action, status, tmp_path, monkeypatch, az_calls):
    lab = LabGraph(lambda policy: policy["state"] == refused)
    monkeypatch.setattr(requests.Session, "request", lambda session, *a, **k: lab(session, *a, **k))
    module = load_module(ROOT / "scripts" / "seed-workload-az.py")
    config = lab_config(tmp_path, LAB_TENANT)

    result = module.main(["--config", str(config), "--run-name", "guard", "--steps", "security", "--disable-security-defaults"])

    manifest = json.loads((tmp_path / "runs" / "guard" / "workload-seed-az-manifest.json").read_text(encoding="utf-8"))
    assert [patch["isEnabled"] for patch in lab.patches] == patches
    assert manifest["security"]["securityDefaultsAction"] == action
    assert manifest["security"]["securityDefaultsFinalState"] is (status == "failed")
    assert manifest["status"] == status and result == (0 if status == "completed" else 1)
    assert bool(manifest["security"]["failedPolicies"]) is (status == "failed")


@pytest.mark.parametrize(("status", "runs"), [
    ({"connectedAs": "op@other.example", "appTenant": OTHER_TENANT}, False),
    ({"connectedAs": "op@other.example", "appTenant": "common"}, False),
    ("Logged out", False),
    ({"connectedAs": "op@contoso.onmicrosoft.com", "appTenant": "common"}, True),
    ({"connectedAs": "op@other.example", "appTenant": LAB_TENANT}, True),
])
def test_m365_commands_run_only_in_a_session_of_the_lab_tenant(status, runs, tmp_path, monkeypatch):
    module = load_module(ROOT / "scripts" / "seed-workload-az.py")
    commands: list[list[str]] = []

    def fake_run(argv, **kwargs):
        if argv[0] != "/bin/m365":
            raise FileNotFoundError(argv[0])
        commands.append(argv[1:])
        return SimpleNamespace(returncode=0, stdout=json.dumps(status), stderr="")

    monkeypatch.setattr(module.subprocess, "run", fake_run)
    monkeypatch.setattr(module.shutil, "which", lambda name: "/bin/m365" if name == "m365" else None)
    cfg = load_example_config()
    cfg["tenant"]["tenantId"] = LAB_TENANT
    log = tmp_path / "log.jsonl"

    module.seed_exchange_baseline(module.JsonlLogger(log), None, cfg, tmp_path, dry_run=False)

    assert commands[0] == ["status", "--output", "json"]
    assert (len(commands) > 1) is runs
    if not runs:
        assert "op@other.example" not in log.read_text(encoding="utf-8")
        plans = json.loads((tmp_path / "exchange-baseline-manifest.json").read_text(encoding="utf-8"))["commandSummary"]["commandPlans"]
        assert "ok" not in {plan["status"] for plan in plans}


def test_interactive_sign_in_wins_over_a_stored_token(tmp_path, monkeypatch):
    module = load_module(ROOT / "scripts" / "seed-workload-az.py")
    monkeypatch.setenv("AZURE_ACCESS_TOKEN", "stored-app-token")
    monkeypatch.setattr(module.GraphClient, "_interactive_access_token", lambda self: "delegated-token")
    client = module.GraphClient(module.JsonlLogger(tmp_path / "log.jsonl"), False, auth_mode="interactive", client_id="app")
    assert client.access_token() == "delegated-token"


def test_a_membership_counts_only_when_the_user_is_in_the_group(tmp_path):
    module = load_module(ROOT / "scripts" / "identity_seed_az.py")
    cfg = load_example_config()
    users = module.build_users(cfg)
    records = {user.alias: {"id": f"id-{user.alias}"} for user in users}
    added: list[str] = []

    class Client:
        logger = module.JsonlLogger(tmp_path / "log.jsonl")

        def iter_pages(self, path):
            return iter(())  # nothing that was just created is listed yet

        def request(self, method, path, *, payload=None):
            added.append(path)
            return {}

    break_glass = cfg["groupNames"]["breakGlass"]
    counts = module.seed_group_memberships(Client(), cfg, records, users, {break_glass: "bg"})

    assert added == ["/groups/bg/members/$ref"] * 2
    assert counts[break_glass] == counts["totalMembers"] == 2
    assert counts["totalOwners"] == 0 and counts["skippedMembers"] > 0
    assert cfg["groupNames"]["admins"] not in counts


@pytest.fixture
def verify_lab(tmp_path):
    """Run the verifier over a complete lab that the caller may damage, and return its checks by name."""
    module = load_module(ROOT / "scripts" / "verify-population-az.py")
    cfg = load_example_config()
    expected = module._load_expected_definitions(cfg, ROOT / "scripts", ROOT / "policies")
    domain = cfg["tenant"]["tenantDomain"]
    pages = {
        "/users": [{"userPrincipalName": f"{user.alias}@{domain}", "userType": "Guest" if user.is_guest else "Member"}
                   for user in expected["plannedUsers"]],
        "/groups": [{"id": name, "displayName": name} for name in (
            *(group.display_name for group in expected["plannedStaticGroups"]),
            *(group["displayName"] for group in expected["plannedDynamicGroups"]))],
        "/identity/conditionalAccess/policies": [
            {"displayName": name, "state": "enabled" if name in expected["enforcedCaDisplayNames"] else "enabledForReportingButNotEnforced"}
            for name in expected["expectedCaDisplayNames"]],
        f"/groups/{cfg['groupNames']['breakGlass']}/members": [
            {"userPrincipalName": f"{alias}@{domain}"} for alias in cfg["actors"]["breakGlassUsers"]],
        f"/groups/{cfg['groupNames']['admins']}/members": [{"userPrincipalName": f"{cfg['actors']['namedAdmin']}@{domain}"}],
    }
    plans = {"policies": {"exchange": 27, "entra": 26, "intune": 23}, "events": expected["expectedCounts"]["scenarioEvents"]}

    class Client:
        def request(self, method, path, **_):
            return {"isEnabled": False} if "identitySecurityDefaults" in path else {"value": []}

        def iter_pages(self, path):
            return iter(pages.get(path.split("?", 1)[0], []))

    def run() -> tuple[dict, int]:
        (tmp_path / "enterprise-policy-artifact-plan.json").write_text(json.dumps({"counts": plans["policies"]}), encoding="utf-8")
        (tmp_path / "enterprise-scenario-plan.json").write_text(json.dumps({"plannedEvents": [{}] * plans["events"]}), encoding="utf-8")
        manifest, failing = module.verify(cfg, tmp_path, ROOT, dry_run=False, logger=module.JsonlLogger(tmp_path / "log.jsonl"), client=Client())
        return {check["name"]: check["status"] for check in manifest["checks"]}, failing

    return SimpleNamespace(run=run, pages=pages, plans=plans, cfg=cfg)


def test_verifier_fails_a_lab_without_defaults_policies_or_break_glass_members(verify_lab):
    names = ("security.defaults", "groups.breakGlass.members", "groups.admins.members")
    checks, failing = verify_lab.run()
    assert failing == 0 and {checks[name] for name in names} == {"pass"}

    for policy in verify_lab.pages["/identity/conditionalAccess/policies"]:
        policy["state"] = "enabledForReportingButNotEnforced"
    verify_lab.pages[f"/groups/{verify_lab.cfg['groupNames']['breakGlass']}/members"].pop()
    verify_lab.pages.pop(f"/groups/{verify_lab.cfg['groupNames']['admins']}/members")
    checks, failing = verify_lab.run()
    assert failing == 3 and {checks[name] for name in names} == {"fail"}


def test_verifier_compares_the_planned_artifacts_with_the_expected_numbers(verify_lab):
    names = [f"artifacts.{name}" for name in ("exchangePolicies", "entraPolicies", "intunePolicies", "scenarioEvents")]
    checks, _ = verify_lab.run()
    assert {checks[name] for name in names} == {"pass"}

    verify_lab.plans.update(policies={"exchange": 24, "entra": 24, "intune": 19}, events=verify_lab.plans["events"] - 1)
    checks, failing = verify_lab.run()
    assert failing == 4 and {checks[name] for name in names} == {"fail"}


# ---- PowerShell steps against a stand-in for Microsoft Graph --------------------------------------------------------

PWSH_LAB = r"""
$ErrorActionPreference = "Stop"
$global:Writes = @()
$global:DefaultsOn = $true
function global:Connect-MgGraph { }
function global:az { "fake-token" }
function global:Get-MgGroup { param($Filter, $ConsistencyLevel, $CountVariable, $ErrorAction)
  $name = $Filter -replace "^displayName eq '", "" -replace "'$", ""
  if ($name -ne $env:NO_GROUP) { [pscustomobject]@{ Id = "id-$name"; DisplayName = $name } } }
function global:Get-MgGroupMember { [pscustomobject]@{ Id = "user-1" }; [pscustomobject]@{ Id = "user-2" } }
function global:Get-MgUser { [pscustomobject]@{ UserPrincipalName = "user@lab.example" } }
function global:Invoke-MgGraphRequest { param($Method, $Uri, $Body, $OutputType, $ErrorAction, $ContentType)
  if ($Method -eq "GET") {
    if ($Uri -like "*/organization*") { return [pscustomobject]@{ value = @([pscustomobject]@{ id = $env:LAB_TENANT; displayName = "Lab" }) } }
    if ($Uri -like "*/me*") { return [pscustomobject]@{ userPrincipalName = "op@lab.example" } }
    if ($Uri -like "*identitySecurityDefaults*") { return [pscustomobject]@{ isEnabled = $global:DefaultsOn } }
    if ($Uri -like "*/team") { return @{ id = "team-1" } }
    return [pscustomobject]@{ value = @() }
  }
  $state = if ($Uri -like "*conditionalAccess*") { ($Body | ConvertFrom-Json).state } else { "" }
  if ($state -and $state -eq $env:REFUSED_STATE) { throw "Forbidden" }
  if ($Uri -like "*identitySecurityDefaults*") { $state = $Body; $global:DefaultsOn = ($Body | ConvertFrom-Json).isEnabled }
  $global:Writes += [ordered]@{ uri = $Uri; state = $state; body = "$Body" }
}
$err = ""
$options = $env:STEP_OPTIONS | ConvertFrom-Json -AsHashtable
try { & $env:STEP_SCRIPT -ConfigPath $env:KIT_CONFIG -RunName lab -RunDirectory $env:RUN_DIR @options | Out-Null } catch { $err = $_.Exception.Message }
[ordered]@{ error = $err; writes = @($global:Writes); defaultsOn = $global:DefaultsOn } | ConvertTo-Json -Compress -Depth 5
"""


@pytest.fixture
def pwsh_step(tmp_path):
    import os
    import subprocess

    pwsh = shutil.which("pwsh")
    if not pwsh:
        pytest.skip("pwsh is not installed")
    driver = tmp_path / "lab-driver.ps1"
    driver.write_text(PWSH_LAB, encoding="utf-8")
    config = lab_config(tmp_path, LAB_TENANT)
    cfg = json.loads(config.read_text(encoding="utf-8"))
    cfg["counts"]["daysOfHistory"] = 1
    config.write_text(json.dumps(cfg), encoding="utf-8")

    def run(step: str, options: dict | None = None, **env: str) -> dict:
        proc = subprocess.run(
            [pwsh, "-NoProfile", "-NonInteractive", "-File", str(driver)], capture_output=True, text=True, timeout=120,
            env={**os.environ, "STEP_SCRIPT": str(ROOT / "scripts" / step), "KIT_CONFIG": str(config), "LAB_TENANT": LAB_TENANT,
                 "RUN_DIR": str(tmp_path / "run"), "STEP_OPTIONS": json.dumps(options or {}), "NO_GROUP": "", "REFUSED_STATE": "", **env})
        assert proc.returncode == 0, proc.stdout + proc.stderr
        return json.loads(proc.stdout.strip().splitlines()[-1])

    return run


def test_powershell_sample_data_reaches_the_users_of_the_all_users_group(pwsh_step):
    result = pwsh_step("07-seed-sample-data.ps1")
    assert result["error"] == ""
    assert any("/sendMail" in write["uri"] for write in result["writes"])


@pytest.mark.parametrize(("refused", "defaults_on"), [("", False), ("enabledForReportingButNotEnforced", True), ("enabled", True)])
def test_powershell_baseline_never_leaves_the_tenant_without_defaults_or_policies(refused, defaults_on, pwsh_step):
    result = pwsh_step("08-secure-baseline.ps1", {"DisableSecurityDefaults": True}, REFUSED_STATE=refused)
    patches = [write["body"] for write in result["writes"] if "identitySecurityDefaults" in write["uri"]]
    assert result["defaultsOn"] is defaults_on and bool(result["error"]) is bool(refused)
    assert len(patches) == {"": 1, "enabledForReportingButNotEnforced": 0, "enabled": 2}[refused]
    assert not [write for write in result["writes"] if "{{" in write["body"]]


def test_powershell_baseline_does_not_post_a_policy_with_a_missing_group(pwsh_step):
    result = pwsh_step("08-secure-baseline.ps1", {"DisableSecurityDefaults": True}, NO_GROUP="DG-GUEST-ACCOUNTS")
    assert "ca-guest-risk-controls.json" in result["error"] and result["defaultsOn"] is True
    assert result["writes"] and not [write for write in result["writes"] if "{{" in write["body"]]


def test_powershell_steps_of_one_run_share_one_manifest(pwsh_step, tmp_path):
    pwsh_step("08-secure-baseline.ps1", REFUSED_STATE="enabledForReportingButNotEnforced")
    pwsh_step("07-seed-sample-data.ps1", {"DryRun": True})
    manifest = json.loads((tmp_path / "run" / "run-manifest.json").read_text(encoding="utf-8"))
    assert manifest["errors"] == 1
    assert {"security", "data"} <= {entry["step"] for entry in manifest["stepLog"]}


@pytest.mark.parametrize("exit_code", [0, 3])
def test_powershell_evidence_step_passes_the_certificate_and_reports_a_failed_collector(exit_code, pwsh_step, tmp_path, monkeypatch):
    import os

    argv, bash = tmp_path / "argv", tmp_path / "bin" / "bash"
    bash.parent.mkdir()
    bash.write_text(f'#!/bin/sh\nprintf "%s\\n" "$@" > "{argv}"\nexit {exit_code}\n', encoding="utf-8")
    bash.chmod(0o755)
    result = pwsh_step(
        "09-collect-evidence.ps1",
        {"AuditClientId": "app", "AuditCertificatePath": "/keys/reader.pem", "AuditCertificateThumbprint": "AB12",
         "AuditRoot": os.path.relpath(tmp_path / "evidence", ROOT)},
        PATH=f"{bash.parent}:{os.environ['PATH']}")
    passed = argv.read_text(encoding="utf-8").splitlines()
    assert passed[passed.index("--certificate-path") + 1] == "/keys/reader.pem" and passed[passed.index("--top") + 1] == "500"
    log = (tmp_path / "run" / "bootstrap-log.jsonl").read_text(encoding="utf-8")
    assert ("evidence.complete" in log) is (exit_code == 0) and bool(result["error"]) is (exit_code != 0)
    assert "/keys/reader.pem" not in log and "AB12" not in log


def test_powershell_bootstrap_plans_the_security_step_before_the_tenant_is_filled(tmp_path):
    import os
    import subprocess

    pwsh = shutil.which("pwsh")
    if not pwsh:
        pytest.skip("pwsh is not installed")
    kit = tmp_path / "kit"
    for folder in ("scripts", "policies"):
        shutil.copytree(ROOT / folder, kit / folder)
    shutil.copy(ROOT / "run-bootstrap.ps1", kit)
    proc = subprocess.run(
        [pwsh, "-NoProfile", "-NonInteractive", "-File", str(kit / "run-bootstrap.ps1"), "-ConfigPath", str(lab_config(tmp_path, LAB_TENANT)),
         "-RunName", "plan", "-RunEvidence", "-DryRun"],
        capture_output=True, text=True, timeout=300, env={**os.environ})
    assert proc.returncode == 0, proc.stdout + proc.stderr
    manifest = json.loads((kit / "runs" / "plan" / "run-manifest.json").read_text(encoding="utf-8"))
    steps = list(dict.fromkeys(entry["step"] for entry in manifest["stepLog"]))
    assert steps.index("identity") < steps.index("security") < min(steps.index(name) for name in ("licensing", "exchange", "teams", "data"))
    assert steps[-1] == "evidence"
