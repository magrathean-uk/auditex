"""The lab identity seeders follow the configuration and count what they skipped. Synthetic data, no tenant."""
from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
LAB_TENANT = "11111111-1111-1111-1111-111111111111"
CORE_TEAM_GROUPS = ["MG-IT-Collab", "MG-Sales-Collab", "MG-Finance-Collab"]


def load_script(name: str):  # noqa: ANN201
    spec = importlib.util.spec_from_file_location(f"identity_configuration_{name.replace('-', '_')}", ROOT / "scripts" / f"{name}.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses look their module up by name
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def identity():  # noqa: ANN201
    return load_script("identity_seed_az")


@pytest.fixture(scope="module")
def workload():  # noqa: ANN201
    return load_script("seed-workload-az")


class Log:
    def __init__(self) -> None:
        self.events: list[tuple[str, str, dict]] = []

    def event(self, message: str, status: str, **details: object) -> None:
        self.events.append((message, status, details))

    def named(self, message: str) -> list[dict]:
        return [details for name, _, details in self.events if name == message]


def small_config(**changes: object) -> dict:
    cfg = json.loads((ROOT / "config.example.json").read_text(encoding="utf-8"))
    cfg["tenant"]["tenantId"] = LAB_TENANT
    cfg["departments"], cfg["departmentDistribution"] = ["Ops"], {"Ops": 3}
    cfg["actors"].update(copilotPilotUsers=["ops.01.staff"], reportingUsers=["ops.02.staff"])
    cfg.update(changes)
    return cfg


# ---- memberships and team owners, Azure CLI route -------------------------------------------------------------------


class GroupGraph:
    """Every group of a run with the enterprise scale on is already in the tenant."""

    dry_run = False

    def __init__(self, identity) -> None:  # noqa: ANN001
        self.logger, self.writes = Log(), []
        self.groups = [group.display_name for group in identity.build_groups(small_config())]

    def iter_pages(self, path: str):  # noqa: ANN201
        return iter([{"displayName": name, "id": name} for name in self.groups])

    def request(self, method: str, path: str, *, payload: dict | None = None) -> dict:
        _, _, group, relation, _ = path.split("/")
        self.writes.append((relation, group, payload["@odata.id"].rsplit("/", 1)[1]))
        return {}


def seed_memberships(identity, cfg: dict, unresolved: tuple[str, ...] = ()) -> tuple[GroupGraph, dict]:  # noqa: ANN001
    graph, users = GroupGraph(identity), identity.build_users(cfg)
    records = {user.alias: {"id": user.alias} for user in users if user.alias not in unresolved}
    return graph, identity.seed_group_memberships(graph, cfg, records, users, {})


def test_groups_of_an_earlier_run_get_no_members_when_the_scale_is_off(identity) -> None:  # noqa: ANN001
    cfg = small_config()
    core = set(cfg["groupNames"].values())
    on, _ = seed_memberships(identity, cfg)
    cfg["enterpriseScale"]["enabled"] = False
    off, counts = seed_memberships(identity, cfg)
    assert {write[1] for write in on.writes} - core  # with the scale on, the same groups are filled
    assert off.writes == [write for write in on.writes if write[1] in core]
    assert counts["skippedMembers"] == 0


def test_no_scale_section_means_core_memberships_only(identity) -> None:  # noqa: ANN001
    cfg = small_config()
    del cfg["enterpriseScale"]
    graph, counts = seed_memberships(identity, cfg)
    assert {write[1] for write in graph.writes} <= set(cfg["groupNames"].values()) and counts["totalMembers"] > 0


def test_a_member_whose_alias_is_unresolved_is_counted_as_skipped(identity) -> None:  # noqa: ANN001
    cfg = small_config()
    cfg["enterpriseScale"]["enabled"] = False
    _, complete = seed_memberships(identity, cfg)
    graph, counts = seed_memberships(identity, cfg, unresolved=("ops.01.staff",))
    # The user was planned for the group of all users and for the Copilot pilot.
    assert (complete["skippedMembers"], counts["skippedMembers"]) == (0, 2)
    assert counts["totalMembers"] == complete["totalMembers"] - 2
    assert {event["group"] for event in graph.logger.named("group.member.skipped")} == {"GG-L0-AllUsers", "GG-Copilot-Pilot"}
    assert not [write for write in graph.writes if write[2] in ("", "ops.01.staff")]


@pytest.mark.parametrize(("configured", "expected"), [
    ({}, CORE_TEAM_GROUPS), ({"teamGroups": None}, CORE_TEAM_GROUPS), ({"teamGroups": []}, []), ({"teamGroups": ["MG-Sales-Collab", "MG-IT-Collab"]}, ["MG-Sales-Collab", "MG-IT-Collab"])])
def test_owners_teams_and_the_verifier_use_the_same_team_groups(identity, workload, configured, expected) -> None:  # noqa: ANN001
    cfg = small_config(**configured)
    graph, counts = seed_memberships(identity, cfg)
    owners = cfg["actors"]["teamOwnerUsers"]
    assert [write[1:] for write in graph.writes if write[0] == "owners"] == [(group, alias) for group in expected for alias in owners]
    assert counts["totalOwners"] == len(expected) * len(owners)

    client = SimpleNamespace(request=lambda method, path, payload=None: {"id": path.split("/")[2]})
    ids = {name: name for name in cfg["groupNames"].values()}
    assert workload.seed_teams(client, Log(), {**cfg, "teamChannels": []}, ids, dry_run=False) == expected

    verifier = load_script("verify-population-az")
    assert verifier._load_expected_definitions(cfg, ROOT / "scripts", ROOT / "policies")["expectedTeamSourceGroups"] == expected


# ---- guest invitations, Azure CLI route -----------------------------------------------------------------------------


@pytest.mark.parametrize("reply", [{}, {"invitedUser": None}, {"invitedUser": {}}, {"invitedUser": {"id": None}}, []])
def test_an_invitation_without_a_user_record_is_no_error_and_no_second_lookup(identity, reply) -> None:  # noqa: ANN001
    calls: list[str] = []

    def request(method: str, path: str, *, payload: dict | None = None) -> object:
        calls.append(f"{method} {path.split('?')[0]}")
        return reply if method == "POST" else {"value": []}

    client, cfg = SimpleNamespace(dry_run=False, logger=Log(), request=request), small_config()
    guest = next(user for user in identity.build_users(cfg) if user.is_guest)
    assert identity.ensure_user(client, cfg, guest) is None
    assert calls == ["GET /users", "GET /users", "POST /invitations"]
    assert client.logger.named("guest.invitation.created")[0]["note"] == "invitation-returned-no-user-record"


# ---- device groups: membership counts and platforms -----------------------------------------------------------------


@pytest.mark.parametrize("helper", ["workload", "windows365"])
@pytest.mark.parametrize(("reply", "adds", "unread"), [
    (0, 1, False), (1, 0, False), ("1", 0, False),
    ({"@odata.count": 0}, 1, False), ({"@odata.count": 1}, 0, False), ({"value": 0}, 1, False), ({"value": 1}, 0, False),
    ({"raw": "\ufeff1"}, 0, False),
    (RuntimeError("GET failed: 403"), 1, True),
    (None, 1, True), (True, 1, True), (-1, 1, True), (1.0, 1, True), ([1], 1, True), ({}, 1, True),
    ({"value": []}, 1, True), ({"raw": "<html>"}, 1, True),
])
def test_a_membership_count_is_read_from_a_number_or_a_dictionary(workload, helper, reply, adds, unread) -> None:  # noqa: ANN001
    module = workload if helper == "workload" else workload.windows365_workload
    posts: list[str] = []

    def request(method: str, path: str, *, payload: dict | None = None) -> object:
        if method == "POST":
            posts.append(path)
            return {}
        if isinstance(reply, Exception):
            raise reply
        return reply

    log = Log()
    module._ensure_directory_object_member(SimpleNamespace(request=request), log, "g", "Group", "d", dry_run=False)
    assert posts == ["/groups/g/members/$ref"] * adds
    assert len(log.named("device.group_member.exists")) == 1 - adds
    assert len(log.named("device.group_member.check.skipped")) == int(unread)


@pytest.mark.parametrize("seeds", [
    {"androidSeed": 3}, {"windows11Seed": 2, "macosSeed": 1, "iosSeed": 2, "androidSeed": 3}, None])
def test_every_device_joins_its_platform_group_and_the_counts_add_up(workload, monkeypatch, seeds) -> None:  # noqa: ANN001
    if seeds is None:
        cfg = json.loads((ROOT / "config.enterprise-lab-max.json").read_text(encoding="utf-8"))
        assert len(workload.build_device_inventory(cfg)) == 100
    else:
        cfg = small_config(devices={"deviceSerialPrefix": "SEED-", **seeds})
    devices = workload.build_device_inventory(cfg)
    members: dict[str, list[str]] = {}
    monkeypatch.setattr(workload, "ensure_device_group", lambda client, logger, name: {"id": f"id-{name}"})
    monkeypatch.setattr(workload, "_ensure_device", lambda client, logger, device, cfg, dry_run: {"id": device["name"]})
    monkeypatch.setattr(workload, "_ensure_directory_object_member",
                        lambda client, logger, group_id, name, object_id, dry_run: members.setdefault(group_id, []).append(object_id))
    log = Log()
    workload.seed_devices(SimpleNamespace(request=lambda *args, **kwargs: {}), log, cfg, dry_run=False)

    groups = workload.DEVICE_GROUPS
    names = {key: [d["name"] for d in devices if d["platform"].startswith(key)] for key in ("windows", "macos", "ios", "android")}
    expected = {f"id-{groups[key]}": found for key, found in names.items() if found}
    assert members == {f"id-{groups['all']}": [d["name"] for d in devices], **expected}

    (planned,), (done,) = log.named("device.plan"), log.named("device.seed.complete")
    plan = workload._build_mdm_enrollment_plan(cfg, devices)
    summary = plan["summary"]
    assert sum(planned[key] for key in ("windows", "macos", "ios", "android")) == planned["planned"] == len(devices)
    assert sum(done[f"{key}Profiles"] for key in ("windows", "mac", "ios", "android")) == done["plannedDeviceCount"]
    assert sum(summary[key] for key in ("windows11", "macos", "ios", "android")) == summary["plannedDevices"]
    commands = [command for step in plan["playbook"]["phase3_enrollment"] for command in step["commands"]]
    slots = [int(command.split()[1]) for command in commands if re.fullmatch(r"Create \d+ .*onboarding slots.*", command)]
    assert len(slots) == 4 and sum(slots) == len(devices)


# ---- PowerShell route -----------------------------------------------------------------------------------------------

# Groups named in LAB.groups are in the tenant from the start. A guest is known by its mail or its otherMails address.
DRIVER = r"""
$ErrorActionPreference = "Stop"
$global:Calls = @()
$global:Groups = @{}
$global:Guests = @{}
$lab = $env:LAB | ConvertFrom-Json
foreach ($name in $lab.groups) { $global:Groups[$name] = $true }
foreach ($entry in $lab.guests) { $global:Guests[$entry] = $true }
function global:Connect-MgGraph { }
function global:az { "fake-token" }
function global:Get-MgGroup { param($Filter, $ConsistencyLevel, $CountVariable, $ErrorAction)
  $name = $Filter -replace "^displayName eq '", "" -replace "'$", ""
  $global:Calls += "FIND $name"
  if ($global:Groups.ContainsKey($name)) { [pscustomobject]@{ Id = $name; DisplayName = $name } } }
function global:New-MgGroup { param($DisplayName, $MailEnabled, $MailNickName, $SecurityEnabled, $GroupTypes, $MembershipRule, $MembershipRuleProcessingState)
  $global:Groups[$DisplayName] = $true
  [pscustomobject]@{ Id = $DisplayName; DisplayName = $DisplayName } }
function global:New-MgGroupMember { param($GroupId, $DirectoryObjectId, $ErrorAction) $global:Calls += "MEMBER $GroupId $DirectoryObjectId" }
function global:Get-MgUser { param($Filter, $ErrorAction)
  if ($Filter -match "^userPrincipalName eq '(.*)'$") {
    if ($Matches[1] -notlike "guest.*") { [pscustomobject]@{ Id = $Matches[1].Split("@")[0]; UserPrincipalName = $Matches[1] } }
    return
  }
  $key = if ($Filter -match "^mail eq '(.*)'$") { "mail:" + $Matches[1] } elseif ($Filter -match "^otherMails/any\(c:c eq '(.*)'\)$") { "other:" + $Matches[1] } else { throw "filter: $Filter" }
  $key = $key.Replace("''", "'")
  if ($global:Guests.ContainsKey($key)) { [pscustomobject]@{ Id = $key; UserPrincipalName = "$key#EXT#" } } }
function global:New-MgInvitation { param($InvitedUserEmailAddress, $InviteRedirectUrl, [switch]$SendInvitationMessage, $InvitedUserDisplayName)
  $global:Calls += "INVITE $InvitedUserEmailAddress $InviteRedirectUrl $SendInvitationMessage"
  $global:Guests["mail:$InvitedUserEmailAddress"] = $true }
function global:Invoke-MgGraphRequest { param($Method, $Uri, $OutputType, $ErrorAction)
  if ($Uri -like "*/organization*") { return [pscustomobject]@{ value = @([pscustomobject]@{ id = $env:LAB_TENANT; displayName = "Lab" }) } }
  return [pscustomobject]@{ userPrincipalName = "op@lab.example" } }
$err = ""
foreach ($round in 1..$lab.rounds) {
  try { & $env:STEP_SCRIPT -ConfigPath $env:KIT_CONFIG -RunName lab -RunDirectory $env:RUN_DIR | Out-Null } catch { $err = $_.Exception.Message }
}
[ordered]@{ error = $err; calls = @($global:Calls) } | ConvertTo-Json -Compress -Depth 5
"""


@pytest.fixture
def pwsh_seed(tmp_path):  # noqa: ANN001, ANN201
    pwsh = shutil.which("pwsh")
    if not pwsh:
        pytest.skip("pwsh is not installed")

    def run(cfg: dict, *, groups: list[str] | None = None, guests: list[str] | None = None, rounds: int = 1) -> list[str]:
        config, driver = tmp_path / "config.json", tmp_path / "driver.ps1"
        config.write_text(json.dumps(cfg), encoding="utf-8")
        driver.write_text(DRIVER, encoding="utf-8")
        lab = {"groups": groups or [], "guests": guests or [], "rounds": rounds}
        done = subprocess.run(
            [pwsh, "-NoProfile", "-NonInteractive", "-File", str(driver)], capture_output=True, text=True, timeout=240,
            env={**os.environ, "STEP_SCRIPT": str(ROOT / "scripts" / "02-seed-identities-groups.ps1"), "KIT_CONFIG": str(config),
                 "RUN_DIR": str(tmp_path / "run"), "LAB_TENANT": LAB_TENANT, "LAB": json.dumps(lab)})
        assert done.returncode == 0, done.stdout + done.stderr
        result = json.loads(done.stdout.strip().splitlines()[-1])
        assert result["error"] == ""
        return result["calls"]

    return run


def test_powershell_groups_of_an_earlier_run_get_no_members_when_the_scale_is_off(identity, pwsh_seed) -> None:  # noqa: ANN001
    cfg = small_config(counts={"targetGuests": 0})
    core, everything = set(cfg["groupNames"].values()), [group.display_name for group in identity.build_groups(cfg)]
    on = [call.split()[1:] for call in pwsh_seed(cfg, groups=everything) if call.startswith("MEMBER ")]
    cfg["enterpriseScale"]["enabled"] = False
    off = [call.split()[1:] for call in pwsh_seed(cfg, groups=everything) if call.startswith("MEMBER ")]
    assert {group for group, _ in on} - core
    assert off and off == [member for member in on if member[0] in core]


def test_powershell_fills_the_scale_groups_like_the_azure_cli_route_without_a_lookup_for_each_user(identity, pwsh_seed) -> None:  # noqa: ANN001
    cfg = small_config(counts={"targetGuests": 0})
    calls = pwsh_seed(cfg)
    graph, _ = seed_memberships(identity, cfg)
    assert {tuple(call.split()[1:]) for call in calls if call.startswith("MEMBER ")} == {
        (group, alias) for relation, group, alias in graph.writes if relation == "members"}
    enterprise = {group.display_name for group in identity.build_groups(cfg)} - set(cfg["groupNames"].values())
    assert {calls.count(f"FIND {name}") for name in enterprise} == {1}


@pytest.mark.parametrize("guest_seed", [
    None, {}, {"domains": ["one.example"]},
    {"addresses": ["only.o'neil@lab.example"], "domains": ["one.example", "two.example"], "inviteRedirectUrl": "https://lab.example/start"},
])
def test_both_routes_invite_the_configured_guests_once_and_send_no_message(identity, pwsh_seed, guest_seed) -> None:  # noqa: ANN001
    cfg = small_config(counts={"targetGuests": 4}, guestSeed=guest_seed)
    if guest_seed is None:
        del cfg["guestSeed"]
    invited = [call.removeprefix("INVITE ") for call in pwsh_seed(cfg, rounds=2) if call.startswith("INVITE ")]
    payloads = [identity.build_guest_invitation_payload(cfg, user) for user in identity.build_users(cfg) if user.is_guest]
    assert invited == [f"{p['invitedUserEmailAddress']} {p['inviteRedirectUrl']} {p['sendInvitationMessage']}" for p in payloads]
    assert len(invited) == 4 and all(call.endswith(" False") for call in invited)


def test_powershell_finds_an_existing_guest_by_either_address(pwsh_seed) -> None:  # noqa: ANN001
    cfg = small_config(counts={"targetGuests": 3}, guestSeed={"addresses": ["a@lab.example", "b@lab.example", "c@lab.example"]})
    calls = pwsh_seed(cfg, guests=["mail:a@lab.example", "other:b@lab.example"])
    assert [call.split()[1] for call in calls if call.startswith("INVITE ")] == ["c@lab.example"]
