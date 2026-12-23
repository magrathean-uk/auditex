"""Set-up scripts, guided run, setup guide, lab kit and release helpers: each test pins one behaviour that failed quietly."""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import pty
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from auditex import cli as auditex_cli
from auditex import guided
from auditex.google_workspace.run import _selected_collectors
from auditex.setup_guide import build_setup_guide

ROOT = Path(__file__).resolve().parents[1]
KIT = ROOT / "tenant-bootstrap"
LAB_TENANT = "11111111-1111-1111-1111-111111111111"
APP_ID = "33333333-3333-3333-3333-333333333333"


def _load(path: Path, name: str):  # noqa: ANN202
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _script(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    path.chmod(0o755)
    return path


# ---- scripts/bootstrap-local-tools.sh: a copy in a stub checkout, so nothing is installed or downloaded ------------


def _stub_checkout(tmp_path: Path) -> tuple[Path, dict[str, str]]:
    checkout = tmp_path / "checkout"
    (checkout / "scripts").mkdir(parents=True)
    script = checkout / "scripts" / "bootstrap-local-tools.sh"
    shutil.copy(ROOT / "scripts" / "bootstrap-local-tools.sh", script)
    venv_python = _script(checkout / ".venv" / "bin" / "python", "#!/bin/sh\nexit 0\n")
    _script(checkout / ".venv" / "bin" / "activate", f'PATH="{venv_python.parent}:$PATH"\n')
    env = {**os.environ, "PYTHON_BIN": str(venv_python), "PATH": f"{tmp_path / 'bin'}:{os.environ['PATH']}"}
    return script, env


def test_setup_never_touches_a_folder_named_by_an_inherited_venv_dir(tmp_path: Path) -> None:
    script, env = _stub_checkout(tmp_path)
    other = tmp_path / "other-project"
    _script(other / "bin" / "python", "#!/bin/sh\nexit 1\n")
    (other / "notes.txt").write_text("keep", encoding="utf-8")

    result = subprocess.run(["bash", str(script)], env={**env, "VENV_DIR": str(other)}, stdin=subprocess.DEVNULL,
                            capture_output=True, text=True, timeout=60, check=False)

    assert result.returncode == 0, result.stderr
    assert (other / "notes.txt").read_text(encoding="utf-8") == "keep"


@pytest.mark.parametrize("left_over", ["no activate script", "Python that does not start"])
def test_setup_builds_an_unusable_venv_again(tmp_path: Path, left_over: str) -> None:
    script, env = _stub_checkout(tmp_path)
    venv = script.parents[1] / ".venv"
    if left_over == "no activate script":
        (venv / "bin" / "activate").unlink()
    else:
        (venv / "bin" / "python").unlink()
        (venv / "bin" / "python").symlink_to(tmp_path / "removed-python")
    # Stands in for "python -m venv": it notes its arguments and writes a complete environment.
    base = _script(tmp_path / "bin" / "base-python", f"""#!/bin/sh
[ "$2" = venv ] || exit 0
printf '%s\\n' "$*" >> {shlex.quote(str(tmp_path / 'venv.log'))}
rm -f "$4/bin/python"
printf '#!/bin/sh\\nexit 0\\n' > "$4/bin/python"
chmod 755 "$4/bin/python"
printf 'PATH="%s:$PATH"\\n' "$4/bin" > "$4/bin/activate"
""")
    for _ in range(2):  # the second run finds a usable environment and keeps it
        result = subprocess.run(["bash", str(script)], env={**env, "PYTHON_BIN": str(base)}, stdin=subprocess.DEVNULL,
                                capture_output=True, text=True, timeout=60, check=False)
        assert result.returncode == 0, result.stderr
        assert (tmp_path / "venv.log").read_text(encoding="utf-8").splitlines() == [f"-m venv --clear {venv}"]


@pytest.mark.parametrize("terminal", [True, False])
def test_setup_replaces_an_old_exchange_module_only_where_the_gallery_question_can_be_asked(
        tmp_path: Path, terminal: bool) -> None:
    script, env = _stub_checkout(tmp_path)
    log, installed = tmp_path / "pwsh.log", tmp_path / "installed"
    # The version check fails, as for a module older than 3.8.0, until the install has run.
    _script(tmp_path / "bin" / "pwsh", f"""#!/bin/sh
printf '%s\\n' "$*" >> {shlex.quote(str(log))}
case "$*" in
  *Install-Module*) touch {shlex.quote(str(installed))} ;;
  *) test -e {shlex.quote(str(installed))} ;;
esac
""")
    master, slave = pty.openpty()
    try:
        result = subprocess.run(["bash", str(script), "--exchange"], env=env,
                                stdin=slave if terminal else subprocess.DEVNULL,
                                capture_output=True, text=True, timeout=60, check=False)
    finally:
        os.close(master)
        os.close(slave)

    calls = log.read_text(encoding="utf-8").splitlines()
    installs = [call for call in calls if "Install-Module" in call]
    assert "[version]'3.8.0'" in calls[0] and "-ge" in calls[0]
    if terminal:
        assert result.returncode == 0, result.stderr
        assert len(installs) == 1
        assert "-Repository PSGallery -RequiredVersion 3.10.1" in installs[0] and "-Force" not in installs[0]
    else:
        assert result.returncode == 1 and installs == []
        assert "-RequiredVersion 3.10.1" in result.stderr


# ---- scripts/tenant-audit-full ------------------------------------------------------------------------------------


def test_tenant_audit_full_ignores_modules_in_the_folder_it_is_started_in(tmp_path: Path) -> None:
    decoy = tmp_path / "azure_tenant_audit"
    decoy.mkdir()
    for name in ("__init__.py", "__main__.py"):
        (decoy / name).write_text("print('DECOY IMPORTED')\n", encoding="utf-8")
    # The appended --help makes the real engine print its options and stop.
    python = _script(tmp_path / "bin" / "python", f'#!/bin/sh\nexec {shlex.quote(sys.executable)} "$@" --help\n')
    env = {**os.environ, "AUDITEX_PYTHON": str(python)}
    env.pop("PYTHONSAFEPATH", None)

    result = subprocess.run(
        ["bash", str(ROOT / "scripts" / "tenant-audit-full"), "--tenant-id", "contoso.example.com", "--client-id", "app-id",
         "--certificate-path", "reader.key.pem", "--certificate-thumbprint", "0" * 40],
        cwd=tmp_path, env=env, capture_output=True, text=True, timeout=120, check=False)

    assert "DECOY" not in result.stdout + result.stderr
    assert result.returncode == 0 and "--auditor-profile" in result.stdout, result.stderr


# ---- guided run ---------------------------------------------------------------------------------------------------


def test_an_aborted_run_does_not_deny_earlier_finished_audits(tmp_path: Path) -> None:
    for ambiguous in (True, False):
        text = " ".join(guided._next_action("ABORTED", None, tmp_path, None, ambiguous, None))
        assert "this run did not finish" in text and "run guided-run again" in text
        assert "nothing it wrote" in text and "report render" not in text


# ---- setup guide --------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("selection", [
    {},
    {"exclude": "google_dns_posture"},
    {"collectors": ["google_directory", "google_dns_posture"], "exclude": ["google_dns_posture"]},
    {"collector_preset": "everything", "exclude": "google_drive_posture, google_dns_posture"},
])
def test_google_guide_commands_select_the_collectors_the_scopes_are_for(selection: dict) -> None:
    guide = build_setup_guide(provider="google", **selection)
    for name, command in guide["commands"].items():
        args = auditex_cli._build_google_parser().parse_args(shlex.split(command)[2:])
        assert _selected_collectors(args) == guide["selected_collectors"], name


# ---- lab kit: populator app ---------------------------------------------------------------------------------------


class _Directory:
    """Answers the two application lookups from a list of apps and records every other call."""

    def __init__(self, apps: list[dict]) -> None:
        self.apps, self.writes = apps, []

    def call(self, method: str, path: str, payload: dict | None = None) -> dict:
        if method != "GET":
            self.writes.append((method, path))
            return {"id": "object-id", "appId": APP_ID, "requiredResourceAccess": []}
        if path.startswith("/applications?$filter=appId"):
            return {"value": [app for app in self.apps if app["appId"] in path]}
        if path.startswith("/applications?$filter=displayName"):
            return {"value": self.apps}
        return {"id": "graph-sp", "appRoles": [], "oauth2PermissionScopes": [], "value": []}


def _app(audience: str = "AzureADMyOrg", app_id: str = APP_ID) -> dict:
    return {"id": "object-id", "appId": app_id, "signInAudience": audience, "requiredResourceAccess": []}


def _populate(tmp_path: Path, apps: list[dict], *, app_id: str | None = None, saved: str | None = None,
              dry_run: bool = False, tenant: str = LAB_TENANT) -> tuple[int, _Directory, Path]:
    module = _load(KIT / "scripts" / "create-lab-populator-app.py", "review_create_lab_populator_app")
    config = tmp_path / "configs" / "permissions.json"
    config.parent.mkdir(exist_ok=True)
    config.write_text(json.dumps({"appDisplayName": "Lab Populator"}), encoding="utf-8")
    manifest = tmp_path / ".secrets" / "lab-populator-app.json"
    if saved:
        manifest.parent.mkdir(exist_ok=True)
        manifest.write_text(json.dumps({"appId": saved, "tenantId": LAB_TENANT, "dryRun": False}), encoding="utf-8")
    directory = _Directory(apps)
    args = argparse.Namespace(config=config, tenant_id=tenant, app_id=app_id, dry_run=dry_run,
                              admin_consent=not dry_run, create_secret=False)
    return module.populate(args, None if dry_run else directory, {}), directory, manifest


@pytest.mark.parametrize(("apps", "options"), [
    ([_app()], {}),  # only the name matches
    ([_app(), _app(app_id="44444444-4444-4444-4444-444444444444")], {}),
    ([_app("AzureADMultipleOrgs")], {"saved": APP_ID}),
    ([], {"app_id": APP_ID}),
])
def test_populator_refuses_an_app_it_cannot_prove_is_its_own(tmp_path: Path, capsys, apps, options) -> None:  # noqa: ANN001
    result, directory, _ = _populate(tmp_path, apps, **options)
    assert result == 5 and directory.writes == []
    assert "Nothing was changed." in capsys.readouterr().err


def test_populator_reuses_its_own_app_by_id_and_a_dry_run_keeps_that_id(tmp_path: Path) -> None:
    result, directory, manifest = _populate(tmp_path, [_app()], saved=APP_ID)
    assert result == 0 and ("POST", "/applications") not in directory.writes

    for tenant in (LAB_TENANT, "55555555-5555-4555-8555-555555555555"):
        assert _populate(tmp_path, [], dry_run=True, tenant=tenant)[0] == 0
        assert json.loads(manifest.read_text(encoding="utf-8"))["appId"] == APP_ID


# ---- lab kit: workload seeder -------------------------------------------------------------------------------------


@pytest.fixture
def workload():  # noqa: ANN201
    return _load(KIT / "scripts" / "seed-workload-az.py", "review_seed_workload_az")


class _Graph:
    def __init__(self, answers: dict[str, dict]) -> None:
        self.answers, self.posts = answers, []

    def request(self, method: str, path: str, payload: dict | None = None, **_: object) -> dict:
        if method != "GET":
            self.posts.append((path, payload))
            return {}
        return self.answers.get(path.split("?", 1)[0], {"value": []})


_LOG = SimpleNamespace(event=lambda *args, **kwargs: None)


def test_a_conditional_access_policy_with_a_missing_group_is_not_created(workload) -> None:  # noqa: ANN001
    cfg = json.loads((KIT / "config.example.json").read_text(encoding="utf-8"))
    names = [*cfg["groupNames"].values(), "DG-GUEST-ACCOUNTS", "DG-HIGH-RISK-IT-ADMIN", "SG-RISK-OVERSHARE-01",
             "MG-RISK-MISSHARE-02"]
    groups = {name: f"id-{name}" for name in names}

    complete = _Graph({})
    summary = workload.seed_security(complete, _LOG, cfg, groups, False)
    assert summary["unresolvedPolicies"] == [] and complete.posts

    break_glass = groups.pop(cfg["groupNames"]["breakGlass"])
    for path, payload in complete.posts:
        assert break_glass in json.dumps(payload["conditions"]["users"]), path
    missing = _Graph({})
    summary = workload.seed_security(missing, _LOG, cfg, groups, False)
    assert missing.posts == [] and summary["seeded"] == 0
    assert "ca-legacy-auth-block.json" in summary["unresolvedPolicies"]
    assert summary["skipped"] == len(summary["unresolvedPolicies"])


def test_only_the_kits_own_intune_policies_are_assigned_and_existing_targets_are_kept(workload, monkeypatch) -> None:  # noqa: ANN001
    group = {"@odata.type": "#microsoft.graph.groupAssignmentTarget", "groupId": "pilot"}
    excluded = {"@odata.type": "#microsoft.graph.exclusionGroupAssignmentTarget", "groupId": "exempt"}
    graph = _Graph({
        "/deviceManagement/deviceCompliancePolicies": {"value": [
            {"id": "kit", "displayName": "Seed-macOS-Compliance"}, {"id": "theirs", "displayName": "Finance pilot"}]},
        "/deviceManagement/deviceConfigurations": {"value": [
            {"id": "other", "displayName": "Seed-macOS-Compliance"}]},  # a kit name, but of the other policy type
        "/deviceManagement/deviceCompliancePolicies/kit/assignments": {"value": [
            {"id": "a1", "target": group}, {"id": "a2", "target": excluded}]},
    })
    monkeypatch.setattr(workload, "build_device_inventory", lambda cfg: [{"platform": "macos"}])
    monkeypatch.setattr(workload, "ensure_device_group", lambda *args, **kwargs: {"id": "group"})
    monkeypatch.setattr(workload, "_ensure_device", lambda *args, **kwargs: None)

    workload.seed_devices(graph, _LOG, {}, dry_run=False)

    ((path, payload),) = graph.posts
    assert path == "/deviceManagement/deviceCompliancePolicies/kit/assign"
    assert payload == {"assignments": [
        {"target": group}, {"target": excluded},
        {"target": {"@odata.type": "#microsoft.graph.allDevicesAssignmentTarget"}},
    ]}


# ---- lab kit: PowerShell dry runs ---------------------------------------------------------------------------------

_DRY_RUN_DRIVER = r"""
$ErrorActionPreference = "Stop"
$global:TenantCalls = @()
foreach ($name in @("Get-MgApplication", "New-MgApplication", "New-MgServicePrincipal", "Get-MgUser", "Get-MgGroup",
                    "Get-MgGroupMember", "Invoke-MgGraphRequest", "Connect-MgGraph")) {
  Set-Item -Path "function:global:$name" -Value ([scriptblock]::Create("`$global:TenantCalls += '$name'; return `$null"))
}
function global:az { $global:TenantCalls += "az"; return $null }
$err = ""
try { & $env:STEP_SCRIPT -ConfigPath $env:KIT_CONFIG -RunName dry -RunDirectory $env:RUN_DIR -DryRun | Out-Null } catch { $err = $_.Exception.Message }
[ordered]@{ error = $err; calls = @($global:TenantCalls) } | ConvertTo-Json -Compress
"""


@pytest.mark.parametrize("step", ["01-create-workload-apps", "03-seed-licenses", "05-seed-teams", "07-seed-sample-data"])
def test_powershell_dry_runs_make_no_tenant_call(tmp_path: Path, step: str) -> None:
    pwsh = shutil.which("pwsh")
    if not pwsh:
        pytest.skip("pwsh is not installed")
    driver = tmp_path / "driver.ps1"
    driver.write_text(_DRY_RUN_DRIVER, encoding="utf-8")
    env = {**os.environ, "STEP_SCRIPT": str(KIT / "scripts" / f"{step}.ps1"),
           "KIT_CONFIG": str(KIT / "config.example.json"), "RUN_DIR": str(tmp_path / "run")}
    done = subprocess.run([pwsh, "-NoProfile", "-NonInteractive", "-File", str(driver)], env=env,
                          capture_output=True, text=True, timeout=120, check=False)
    assert done.returncode == 0, done.stdout + done.stderr
    assert json.loads(done.stdout.strip().splitlines()[-1]) == {"error": "", "calls": []}
    assert "would" in (tmp_path / "run" / "bootstrap-log.jsonl").read_text(encoding="utf-8") or step.startswith("07")


# ---- memory benchmark ---------------------------------------------------------------------------------------------


def test_the_masking_check_fails_when_even_the_local_report_prints_no_name(tmp_path: Path, monkeypatch, capsys) -> None:  # noqa: ANN001
    harness = _load(ROOT / "benchmarks" / "html_peak.py", "review_html_peak")

    def nameless(run_dir: Path, work_dir: Path, profile: str) -> tuple[int, Path]:
        report = work_dir / "report.html"
        report.write_text("<p>normalized/users.json</p>", encoding="utf-8")
        return 1, report

    monkeypatch.setattr(harness, "render_child", nameless)
    assert harness.run(["--records", "4", "--profile", "shareable", "--require-masked"]) == 3
    assert "masking was not checked" in capsys.readouterr().err


# ---- parity sweep -------------------------------------------------------------------------------------------------


def _parity(monkeypatch):  # noqa: ANN001, ANN202
    monkeypatch.syspath_prepend(str(ROOT / "scripts"))
    return _load(ROOT / "scripts" / "scuba-parity-sweep.py", "review_scuba_parity_sweep")


def test_a_parity_run_is_publishable_only_when_every_requested_tenant_was_judged(monkeypatch) -> None:  # noqa: ANN001
    summary = _parity(monkeypatch).summary

    def publishable(*, count: int = 200, incomplete: tuple[str, ...] = (), scored: int = 200, **changes: int) -> bool:
        aggregate = {**summary.new_aggregate(), "tenants": 200, "rendered": 200, **changes}
        if scored:
            aggregate["cells"] = {"GWS.TOY.1.1v1": {"met/toy": {"pass": {"agree": scored}}}}
        document = summary.summarise({"gws": aggregate}, pins={}, specs={"gws": {"count": count}}, incomplete=incomplete)
        assert f"Tenants 200 of {count} requested" in summary.render_markdown(document)
        return document["providers"]["gws"]["publishable"]

    assert publishable() is True
    assert publishable(upstream_errors=2) is True
    assert publishable(upstream_errors=3) is False
    assert publishable(count=400) is False  # a --limit pilot, or a shard that is not there
    assert publishable(rendered=1, unrenderable=199) is False  # tried, but never judged
    assert publishable(incomplete=("gws",)) is False
    assert publishable(scored=0) is False


@pytest.mark.parametrize(("shards", "complete"), [
    (["0-of-2", "1-of-2"], True), (["0-of-2"], False), (["0-of-1", "0-of-2", "1-of-2"], False), (["1-of-2", "2-of-3"], False),
])
def test_parity_shards_are_complete_only_as_one_whole_set(tmp_path: Path, monkeypatch, shards, complete) -> None:  # noqa: ANN001
    for name in shards:
        (tmp_path / f"shard-{name}").mkdir()
        (tmp_path / f"shard-{name}" / "aggregate.json").write_text("{}", encoding="utf-8")
    assert _parity(monkeypatch).shards_complete(tmp_path) is complete
