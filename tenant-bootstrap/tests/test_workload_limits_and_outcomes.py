"""The lab workload seeders keep to their limits and report what really happened. Synthetic data, no tenant."""
from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
from collections import Counter
from pathlib import Path
from types import SimpleNamespace

import pytest
import requests

ROOT = Path(__file__).resolve().parents[1]
LAB_TENANT = "11111111-1111-1111-1111-111111111111"
CA_POLICIES = "/identity/conditionalAccess/policies"
SECURITY_DEFAULTS = "/policies/identitySecurityDefaultsEnforcementPolicy"


@pytest.fixture
def workload():
    spec = importlib.util.spec_from_file_location("limits_seed_workload_az", ROOT / "scripts" / "seed-workload-az.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Log:
    def __init__(self) -> None:
        self.events: list[tuple[str, str, dict]] = []

    def event(self, message: str, status: str, **details: object) -> None:
        self.events.append((message, status, details))

    def last(self, message: str) -> dict:
        return [details for name, _, details in self.events if name == message][-1]


def example_config(name: str = "config.example.json") -> dict:
    return json.loads((ROOT / name).read_text(encoding="utf-8"))


# ---- sample data: day limit and channel lists -----------------------------------------------------------------------


class SampleGraph:
    """Two users and some teams; `channels(team, day)` answers a channel read, `refuse(channel, day)` a message post."""

    def __init__(self, channels, refuse=lambda channel, day: None) -> None:  # noqa: ANN001
        self.channels, self.refuse = channels, refuse
        self.reads: list[str] = []
        self.posts: list[str] = []
        self.messages: list[tuple[int, str]] = []
        self.day = 0
        self.session = SimpleNamespace(headers={"Authorization": "Bearer lab"}, put=self._put)

    def _put(self, *_: object, **__: object) -> SimpleNamespace:
        self.posts.append("drive")
        return SimpleNamespace(status_code=201, text="")

    def iter_pages(self, path: str):  # noqa: ANN201
        return iter([{"id": f"u{n}", "userPrincipalName": f"u{n}@lab.example", "mail": f"u{n}@lab.example"} for n in (1, 2)])

    def request(self, method: str, path: str, payload: dict | None = None) -> dict:
        if method == "GET":
            team = path.split("/")[2]
            self.reads.append(team)
            return {"value": [{"id": f"{team}-{name}", "displayName": name} for name in self.channels(team, self.day)]}
        self.posts.append(path)
        if path.endswith("/sendMail"):
            self.day += 1
        if path.endswith("/messages"):
            channel = path.split("/")[4]
            self.messages.append((self.day, channel))
            status = self.refuse(channel, self.day)
            if status:
                raise RuntimeError(f"POST https://graph.microsoft.com/v1.0{path} failed: {status} {{}}")
        return {}


def seed_samples(workload, graph: SampleGraph, max_days: int | None, *, configured: int = 5, teams: int = 1) -> dict:  # noqa: ANN001
    cfg, log = example_config(), Log()
    cfg["counts"]["daysOfHistory"] = configured
    workload.seed_sample_data(graph, log, cfg, {cfg["groupNames"]["allUsers"]: "all"}, [f"t{n}" for n in range(teams)],
                              max_days=max_days, dry_run=False)
    return log.last("sample.seed.done")


@pytest.mark.parametrize(("argv", "days"), [([], 5), (["--days", "0"], 0), (["--days", "1"], 1), (["--days", "9"], 5)])
def test_the_day_limit_bounds_the_history_and_zero_creates_none(workload, argv, days) -> None:  # noqa: ANN001
    graph = SampleGraph(lambda team, day: ["General"])
    done = seed_samples(workload, graph, workload.build_parser().parse_args(argv).days)
    assert done["days"] == done["mailCreated"] == graph.day == days
    assert bool(graph.posts) is bool(days) and bool(graph.reads) is bool(days)


@pytest.mark.parametrize("value", ["-1", "-180", "many"])
def test_a_negative_day_limit_is_refused(workload, value, capsys) -> None:  # noqa: ANN001
    with pytest.raises(SystemExit) as stopped:
        workload.build_parser().parse_args(["--days", value])
    assert stopped.value.code == 2 and "--days" in capsys.readouterr().err


def test_zero_day_sample_does_not_need_existing_users_or_groups(workload) -> None:  # noqa: ANN001
    log = Log()
    workload.seed_sample_data(None, log, example_config(), {}, ["team"], max_days=0, dry_run=False)
    assert all(value == 0 for value in log.last("sample.seed.done").values())


def test_each_teams_channel_list_is_read_once_and_the_targets_keep_their_order(workload) -> None:  # noqa: ANN001
    graph = SampleGraph(lambda team, day: ["Projects", "Private", "General", "Incidents"])
    done = seed_samples(workload, graph, None, configured=180, teams=16)
    assert graph.reads == [f"t{n}" for n in range(16)]
    one_day = [f"t{n}-{name}" for n in range(16) for name in ("Projects", "General", "Incidents")]
    assert graph.messages == [(day, channel) for day in range(1, 181) for channel in one_day]
    assert done["teamMessagesCreated"] == 180 * 48 and done["teamMessagesSkipped"] == 0


def test_a_channel_removed_during_the_run_is_skipped_once_and_then_left_out(workload) -> None:  # noqa: ANN001
    gone_from = 3
    graph = SampleGraph(lambda team, day: ["Projects", "General"] if day >= gone_from else ["Incidents", "Projects", "General"],
                        lambda channel, day: 404 if channel.endswith("Incidents") and day >= gone_from else None)
    done = seed_samples(workload, graph, None)
    assert Counter(channel for _, channel in graph.messages) == {"t0-Projects": 5, "t0-General": 5, "t0-Incidents": 3}
    assert graph.reads == ["t0"] * 3  # day 1, and days 4 and 5, when the list lacks a channel
    assert (done["teamMessagesCreated"], done["teamMessagesSkipped"]) == (12, 1)


def test_a_channel_that_graph_lists_late_still_gets_its_messages(workload) -> None:  # noqa: ANN001
    graph = SampleGraph(lambda team, day: ["General", "Incidents", "Projects"] if day >= 3 else ["General"])
    done = seed_samples(workload, graph, None)
    assert Counter(channel for _, channel in graph.messages) == {"t0-General": 5, "t0-Incidents": 3, "t0-Projects": 3}
    assert graph.reads == ["t0"] * 3 and done["teamMessagesSkipped"] == 0


def test_refused_messages_are_counted_without_reading_the_channels_again(workload) -> None:  # noqa: ANN001
    graph = SampleGraph(lambda team, day: ["General", "Incidents", "Projects"], lambda channel, day: 403)
    done = seed_samples(workload, graph, None)
    assert graph.reads == ["t0"] and (done["teamMessagesCreated"], done["teamMessagesSkipped"]) == (0, 15)


@pytest.mark.parametrize("wrapper", ["run-enterprise-lab-max.sh", "run-bootstrap-azurecli.sh"])
def test_the_wrappers_refuse_a_negative_day_limit_before_any_seeding(wrapper, tmp_path) -> None:  # noqa: ANN001
    kit, log = tmp_path / "kit", tmp_path / "python.log"
    kit.mkdir()
    shutil.copy(ROOT / wrapper, kit)
    (tmp_path / "bin").mkdir()
    python = tmp_path / "bin" / "python3"
    python.write_text(f'#!/bin/sh\necho "$1" >> "{log}"\n', encoding="utf-8")
    python.chmod(0o755)
    done = subprocess.run(["bash", str(kit / wrapper), "--days", "-1"], capture_output=True, text=True, timeout=60,
                          env={"PATH": f"{python.parent}:/usr/bin:/bin", "HOME": str(tmp_path)})
    assert done.returncode == 2 and "--days" in done.stderr and not log.exists()


# ---- device seeding: one scan of the kit's Intune policies ----------------------------------------------------------


def test_the_kits_intune_policies_are_decoded_once_per_device_seeding(workload, monkeypatch, tmp_path) -> None:  # noqa: ANN001
    folder = tmp_path / "policies" / "intune"
    folder.mkdir(parents=True)
    compliance, configuration = "#microsoft.graph.macOSCompliancePolicy", "#microsoft.graph.macOSGeneralDeviceConfiguration"
    for name, text in {
        "a": json.dumps({"@odata.type": compliance, "displayName": "Kit compliance"}),
        "b": json.dumps({"@odata.type": configuration, "displayName": "Kit configuration"}),
        "c": json.dumps({"@odata.type": "#microsoft.graph.deviceCategory", "displayName": "Kit category"}),
        "d": json.dumps({"@odata.type": configuration}),
        "e": "{not json",
    }.items():
        (folder / f"{name}.json").write_text(text, encoding="utf-8")
    decoded: list[str] = []
    real_read = Path.read_text
    monkeypatch.setattr(Path, "read_text", lambda path, *a, **k: decoded.append(path.name) or real_read(path, *a, **k))
    monkeypatch.setattr(workload, "__file__", str(tmp_path / "scripts" / "seed-workload-az.py"))
    monkeypatch.setattr(workload, "build_device_inventory", lambda cfg: [{"platform": "macos"}])
    monkeypatch.setattr(workload, "ensure_device_group", lambda *args, **kwargs: {"id": "group"})
    monkeypatch.setattr(workload, "_ensure_device", lambda *args, **kwargs: None)
    assigned: list[tuple[str, str]] = []
    monkeypatch.setattr(workload, "_assign_to_all_devices",
                        lambda *args, policy_type, policy_name, **kwargs: assigned.append((policy_type, policy_name)))
    # The tenant holds every name under both types; each type takes only the names of its own.
    tenant = {"value": [{"id": name, "displayName": name} for name in ("Kit configuration", "Theirs", "Kit category", "Kit compliance")]}

    workload.seed_devices(SimpleNamespace(request=lambda *args, **kwargs: tenant), Log(), {}, dry_run=False)

    assert sorted(decoded) == ["a.json", "b.json", "c.json", "d.json", "e.json"]
    assert assigned == [("deviceCompliancePolicies", "Kit compliance"), ("deviceConfigurations", "Kit configuration")]


# ---- Conditional Access: a creation conflict ------------------------------------------------------------------------


class ConflictGraph:
    """Security defaults are on. No policy is found before its creation, and every creation in `conflicts` conflicts.

    `state` is what the read after a conflict finds: a policy state, None for no such policy, "unreadable" or "timeout".
    """

    def __init__(self, conflicts: str | None, state: str | None) -> None:
        self.conflicts, self.state, self.posted, self.defaults = conflicts, state, set(), []

    def request(self, method: str, path: str, payload: dict | None = None) -> dict:
        if path == SECURITY_DEFAULTS:
            if method == "PATCH":
                self.defaults.append(payload["isEnabled"])
            return {"isEnabled": True}
        if method == "POST":
            assert path == CA_POLICIES
            self.posted.add(payload["displayName"])
            if self.conflicts in (None, payload["state"]):
                raise RuntimeError(f"POST {path} failed: 409 {{'error': {{'code': 'Conflict'}}}}")
            return {"id": "new"}
        name = path.split("displayName eq '", 1)[1].split("'&", 1)[0]
        if name not in self.posted or self.state is None:
            return {"value": []}
        if self.state == "unreadable":
            raise RuntimeError(f"GET {path} failed: 403 {{}}")
        if self.state == "timeout":
            raise requests.Timeout("no answer")
        if self.state == "wrong-name":
            return {"value": [{"id": "old", "displayName": "An unrelated policy", "state": "enabled"}]}
        if self.state == "malformed":
            return {"value": None}
        return {"value": [{"id": "old", "displayName": name, "state": self.state}]}


def seed_policies(workload, graph: ConflictGraph) -> dict:  # noqa: ANN001
    cfg = example_config()
    groups = {name: f"id-{name}" for name in [*cfg["groupNames"].values(), "DG-GUEST-ACCOUNTS", "DG-HIGH-RISK-IT-ADMIN",
                                              "SG-RISK-OVERSHARE-01", "MG-RISK-MISSHARE-02"]}
    return workload.seed_security(graph, Log(), cfg, groups, False, disable_security_defaults_flag=True)


@pytest.mark.parametrize("state", [None, "disabled", "enabledForReportingButNotEnforced", "unreadable", "timeout", "wrong-name", "malformed"])
def test_conflicts_without_a_confirmed_enforced_policy_fail_and_restore_the_defaults(workload, state) -> None:  # noqa: ANN001
    graph = ConflictGraph(None, state)
    summary = seed_policies(workload, graph)
    assert graph.defaults == [False, True]
    assert summary["securityDefaultsAction"] == "restored" and summary["securityDefaultsFinalState"] is True
    assert summary["seeded"] == 0 and summary["failedPolicies"]


def test_conflicts_with_policies_that_are_read_back_as_enforced_complete(workload) -> None:  # noqa: ANN001
    graph = ConflictGraph(None, "enabled")
    summary = seed_policies(workload, graph)
    assert graph.defaults == [False] and summary["failedPolicies"] == []


def test_one_created_policy_keeps_the_defaults_off_and_an_unconfirmed_one_still_fails(workload) -> None:  # noqa: ANN001
    graph = ConflictGraph("enabled", None)
    original = graph.request
    created: list[str] = []

    def first_enforced_is_created(method: str, path: str, payload: dict | None = None) -> dict:
        if method == "POST" and payload["state"] == "enabled" and not created:
            created.append(payload["displayName"])
            return {"id": "new"}
        return original(method, path, payload)

    graph.request = first_enforced_is_created
    summary = seed_policies(workload, graph)
    assert graph.defaults == [False] and summary["securityDefaultsFinalState"] is False
    assert summary["failedPolicies"] and created[0] not in summary["failedPolicies"]


# ---- PowerShell steps: counts ---------------------------------------------------------------------------------------

DRIVER = r"""
$ErrorActionPreference = "Stop"
$global:Calls = @()
$lab = $env:LAB | ConvertFrom-Json -AsHashtable
$global:Lab = $lab
function global:Connect-MgGraph { }
function global:az { "fake-token" }
function global:Get-MgGroup { [pscustomobject]@{ Id = "group" } }
function global:Get-MgGroupMember { foreach ($n in 1..$global:Lab.members) { [pscustomobject]@{ Id = "user-$n" } } }
function global:Get-MgUser { param($Filter, $UserId, $Property, $ErrorAction)
  if ($UserId) { return [pscustomobject]@{ UserPrincipalName = "$UserId@lab.example" } }
  $upn = $Filter -replace "^userPrincipalName eq '", "" -replace "'$", ""
  $alias = $upn.Split("@")[0]
  $global:Calls += "USER $alias"
  if ($global:Lab.users.ContainsKey($alias)) {
    $licences = @(if ($global:Lab.users[$alias]) { [pscustomobject]@{ SkuId = "seed" } })
    [pscustomobject]@{ Id = $alias; UserPrincipalName = $upn; AssignedLicenses = $licences }
  }
}
function global:Invoke-MgGraphRequest { param($Method, $Uri, $Body, $OutputType, $ErrorAction, $ContentType)
  $path = $Uri -replace "^https://graph.microsoft.com/v1.0", ""
  if ($path -like "/organization*") { return [pscustomobject]@{ value = @([pscustomobject]@{ id = $env:LAB_TENANT; displayName = "Lab" }) } }
  if ($path -like "/me*") { return [pscustomobject]@{ userPrincipalName = "op@lab.example" } }
  $global:Calls += "$Method $path"
  if ($path -eq "/subscribedSkus") {
    return @{ value = @(@{ skuPartNumber = "SEED"; skuId = "seed"; prepaidUnits = @{ enabled = $global:Lab.seats }; consumedUnits = 0 }) } }
  if ($path -like "*/channels") { return [pscustomobject]@{ Value = @() } }
}
$err = ""
try { & $env:STEP_SCRIPT -ConfigPath $env:KIT_CONFIG -RunName lab -RunDirectory $env:RUN_DIR | Out-Null } catch { $err = $_.Exception.Message }
[ordered]@{ error = $err; calls = @($global:Calls) } | ConvertTo-Json -Compress -Depth 5
"""


def run_step(tmp_path: Path, step: str, cfg: dict, lab: dict) -> tuple[list[str], dict]:
    """The Graph calls of one PowerShell step and the details of each event in its log, by event name."""
    pwsh = shutil.which("pwsh")
    if not pwsh:
        pytest.skip("pwsh is not installed")
    cfg["tenant"]["tenantId"] = LAB_TENANT
    config, driver, run_dir = tmp_path / "config.json", tmp_path / "driver.ps1", tmp_path / "run"
    config.write_text(json.dumps(cfg), encoding="utf-8")
    driver.write_text(DRIVER, encoding="utf-8")
    done = subprocess.run(
        [pwsh, "-NoProfile", "-NonInteractive", "-File", str(driver)], capture_output=True, text=True, timeout=240,
        env={**os.environ, "STEP_SCRIPT": str(ROOT / "scripts" / step), "KIT_CONFIG": str(config), "RUN_DIR": str(run_dir),
             "LAB_TENANT": LAB_TENANT, "LAB": json.dumps(lab)})
    assert done.returncode == 0, done.stdout + done.stderr
    result = json.loads(done.stdout.strip().splitlines()[-1])
    assert result["error"] == ""
    decoder, text, events = json.JSONDecoder(), (run_dir / "bootstrap-log.jsonl").read_text(encoding="utf-8-sig").strip(), {}
    while text:
        entry, end = decoder.raw_decode(text)
        events.setdefault(entry["message"], []).append(entry["details"])
        text = text[end:].lstrip()
    return result["calls"], events


@pytest.mark.parametrize(("seats", "assigned", "skipped"), [
    (0, 0, ["target-user-missing", "seat-limit-reached", "seat-limit-reached", "seat-limit-reached"]),
    (2, 2, ["target-user-missing", "seat-limit-reached"]),
    (9, 3, ["target-user-missing"]),
])
def test_powershell_mailbox_licences_count_only_real_assignments(tmp_path, seats, assigned, skipped) -> None:  # noqa: ANN001
    cfg = example_config()
    # The licensed user comes last, so it is still told apart from a skipped one after the seats have run out.
    cfg["actors"].update(dailyUser="missing", namedAdmin="one", breakGlassUsers=[])
    cfg["departments"], cfg["departmentDistribution"] = ["Ops"], {"Ops": 3}
    cfg["licenses"] = {"base": "SEED", "copilotPilot": "SEED", "powerBi": "SEED", "entraP2": "SEED", "cloudPcBusinessUser": "",
                       "cloudPcBusiness": "", "mailboxSeed": "SEED", "mailboxSeedMaxUsers": 25, "mailboxSeedExcludeAliases": []}
    users = {"one": False, "ops.01.staff": False, "ops.02.staff": False, "ops.03.staff": True}

    calls, events = run_step(tmp_path, "03-seed-licenses.ps1", cfg, {"users": users, "seats": seats, "members": 1})

    (summary,) = events["license.mailboxSeed.summary"]
    posted = [call for call in calls if call.startswith("POST /users/")]
    assert summary["assigned"] == len(posted) == assigned
    assert summary["alreadyAssigned"] == len(events["license.mailboxSeed.alreadyAssigned"]) == 1
    assert [event["reason"] for event in events["license.mailboxSeed.skipUser"]] == skipped
    assert summary["targeted"] == 5 == summary["assigned"] + summary["alreadyAssigned"] + summary["skipped"]
    assert Counter(call for call in calls if call.startswith("USER ")).most_common(1)[0][1] == 1
    assert calls.count("GET /subscribedSkus") == 5  # one for each of the four group licences, one for the mailbox step


@pytest.mark.parametrize("members", [1, 12, 13, 32])
def test_powershell_sample_mail_count_is_the_number_of_submissions(tmp_path, members) -> None:  # noqa: ANN001
    cfg = example_config()
    cfg["counts"]["daysOfHistory"] = 2
    calls, events = run_step(tmp_path, "07-seed-sample-data.ps1", cfg, {"users": {}, "seats": 0, "members": members})
    sent = [call for call in calls if call.endswith("/sendMail")]
    (done,) = events["sampledata.seed.done"]
    assert done["mails"] == len(sent) == 2 * min(members, 12)
