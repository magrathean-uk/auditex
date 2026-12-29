"""Which Cloud PC licence the lab kit may assign. All tenants, users and SKU ids are made up; no request leaves the test."""
from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CONFIGS = ("config.example.json", "config.enterprise-lab-max.json")
TENANT = "11111111-2222-4333-8444-555555555555"
ENTERPRISE, BUSINESS = "CPC_E_2C_8GB_128GB", "CPC_B_2C_8RAM_128GB"

_spec = importlib.util.spec_from_file_location("windows365_licences_workload", ROOT / "scripts" / "windows365_workload.py")
assert _spec and _spec.loader
workload = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(workload)


class Logger:
    def event(self, *_args, **_details) -> None:
        pass


class Graph:
    """Holds the subscriptions and one pilot user, and records every write."""

    def __init__(self, seats: dict[str, int], held: tuple[str, ...] = ()) -> None:
        self.seats, self.held, self.writes = seats, held, []

    def request(self, method, path, payload=None, **_options):
        if method != "GET":
            self.writes.append((path, payload))
            return {}
        if path.startswith("/subscribedSkus"):
            return {"value": [
                {"skuPartNumber": name, "skuId": f"id-{name}", "prepaidUnits": {"enabled": 2}, "consumedUnits": 2 - free}
                for name, free in self.seats.items()
            ]}
        if path.startswith("/users?"):
            return {"value": [{"id": "pilot", "userPrincipalName": "daily.user@lab.example",
                               "assignedLicenses": [{"skuId": f"id-{name}"} for name in self.held]}]}
        return {"value": []}

    def assigned(self) -> list[str]:
        return [row["skuId"].removeprefix("id-") for path, payload in self.writes
                if path.endswith("/assignLicense") for row in payload["addLicenses"]]


def lab_config(allowed: object = False, *, name: str = CONFIGS[0], **licenses: str) -> dict:
    cfg = json.loads((ROOT / name).read_text(encoding="utf-8"))
    cfg["tenant"].update(tenantId=TENANT, tenantDomain="lab.example")
    cfg["windows365"]["allowBusinessEnrollment"] = allowed
    cfg["licenses"].update(licenses)
    return cfg


def assign(graph: Graph, cfg: dict) -> dict:
    return workload.assign_direct_cloud_pc_license(graph, Logger(), cfg, False)


@pytest.mark.parametrize("name", CONFIGS)
def test_supplied_configurations_do_not_allow_business(name):
    cfg = json.loads((ROOT / name).read_text(encoding="utf-8"))
    assert cfg["windows365"]["allowBusinessEnrollment"] is False


@pytest.mark.parametrize("name", CONFIGS)
@pytest.mark.parametrize(("seats", "reason"), [
    ({BUSINESS: 2}, "sku-not-found"),
    ({BUSINESS: 2, ENTERPRISE: 0}, "no-available-seats"),
], ids=["enterprise-absent", "enterprise-exhausted"])
def test_business_is_not_assigned_when_fallback_is_off(name, seats, reason):
    graph = Graph(seats)
    summary = assign(graph, lab_config(name=name))
    assert graph.writes == []
    assert (summary["licenseAssigned"], summary["reason"], summary["selectedSku"]) == (False, reason, ENTERPRISE)


@pytest.mark.parametrize("seats", [{BUSINESS: 2}, {BUSINESS: 2, ENTERPRISE: 0}], ids=["enterprise-absent", "enterprise-exhausted"])
def test_business_is_assigned_when_fallback_is_on(seats):
    graph = Graph(seats)
    summary = assign(graph, lab_config(True))
    assert graph.assigned() == [BUSINESS]
    assert (summary["licenseAssigned"], summary["selectedSku"]) == (True, BUSINESS)


@pytest.mark.parametrize("allowed", [False, True])
def test_enterprise_with_a_free_seat_comes_first(allowed):
    graph = Graph({BUSINESS: 2, ENTERPRISE: 1})
    assign(graph, lab_config(allowed))
    assert graph.assigned() == [ENTERPRISE]


@pytest.mark.parametrize(("seats", "expected"), [({BUSINESS: 2}, []), ({BUSINESS: 2, ENTERPRISE: 1}, [ENTERPRISE])])
def test_a_wide_preferred_pattern_does_not_reach_business(seats, expected):
    graph = Graph(seats)
    assign(graph, lab_config(cloudPcEnterprise="CPC_"))
    assert graph.assigned() == expected


@pytest.mark.parametrize("size", ["512_GB", "1_TB"])
@pytest.mark.parametrize("allowed", [False, True])
def test_the_16_vcpu_business_skus_have_another_name_and_the_same_rule(allowed, size):
    sku = f"Windows_365_Business_16_vCPU,_64_GB,_{size}"
    graph = Graph({sku: 2})
    assign(graph, lab_config(allowed, cloudPcEnterprise="Windows_365"))
    assert graph.assigned() == ([sku] if allowed else [])


@pytest.mark.parametrize("allowed", ["false", "true", 1, None])
def test_only_a_json_true_allows_business(allowed):
    graph = Graph({BUSINESS: 2})
    assign(graph, lab_config(allowed))
    assert graph.writes == []


def test_a_business_licence_the_pilot_already_holds_is_not_accepted_when_fallback_is_off():
    summary = assign(Graph({BUSINESS: 1}, held=(BUSINESS,)), lab_config())
    assert (summary["licenseAssigned"], summary["reason"]) == (False, "sku-not-found")


def test_the_pilot_is_blocked_before_any_write_when_only_business_is_left(tmp_path):
    graph = Graph({BUSINESS: 2})
    summary = workload.seed_windows365(graph, Logger(), lab_config(), tmp_path, {}, dry_run=False)
    assert graph.writes == []
    assert (summary["status"], summary["blockers"], summary["selectedSku"]) == ("blocked", ["license"], ENTERPRISE)


# The PowerShell licence step, run in full against stand-ins for Microsoft Graph and az.
_DRIVER = r"""
$ErrorActionPreference = "Stop"
$global:Assigned = @()
function global:az { "synthetic" }
function global:Get-Module { param([switch]$ListAvailable, $Name) [pscustomobject]@{ Name = $Name } }
function global:Connect-MgGraph { }
function global:Get-MgGroup { [pscustomobject]@{ Id = "group" } }
function global:Get-MgUser { [pscustomobject]@{ Id = "pilot"; AssignedLicenses = @() } }
function global:Invoke-MgGraphRequest {
  param($Method, $Uri, $Body, $OutputType)
  if ($Method -eq "POST") {
    $global:Assigned += @(($Body | ConvertFrom-Json).addLicenses | ForEach-Object { "$($_.skuId)" })
    return
  }
  if ($Uri -like "*/organization*") { return [pscustomobject]@{ value = @([pscustomobject]@{ id = $env:ORG_ID }) } }
  if ($Uri -like "*/me*") { return [pscustomobject]@{ userPrincipalName = "operator@lab.example" } }
  $skus = $env:SKUS -split "," | ForEach-Object {
    [pscustomobject]@{ skuPartNumber = $_; skuId = $_; consumedUnits = 0; prepaidUnits = [pscustomobject]@{ enabled = 50 } }
  }
  return [pscustomobject]@{ value = @($skus) }
}
& $env:STEP_SCRIPT -ConfigPath $env:KIT_CONFIG -RunName licences -RunDirectory $env:RUN_DIR -DryRun:($env:DRY -eq "1") | Out-Null
[ordered]@{ assigned = @($global:Assigned) } | ConvertTo-Json -Compress
"""


def run_licence_step(tmp_path: Path, cfg: dict, *, dry_run: bool = False) -> tuple[list[str], list[dict]]:
    pwsh = shutil.which("pwsh")
    if not pwsh:
        pytest.skip("pwsh is not installed")
    config, driver, run_dir = tmp_path / "config.json", tmp_path / "driver.ps1", tmp_path / "run"
    config.write_text(json.dumps(cfg), encoding="utf-8")
    driver.write_text(_DRIVER, encoding="utf-8")
    licenses = cfg["licenses"]
    skus = [licenses[key] for key in ("base", "copilotPilot", "powerBi", "entraP2", "mailboxSeed")]
    env = {**os.environ, "STEP_SCRIPT": str(ROOT / "scripts" / "03-seed-licenses.ps1"), "KIT_CONFIG": str(config),
           "RUN_DIR": str(run_dir), "ORG_ID": TENANT, "DRY": "1" if dry_run else "", "SKUS": ",".join([*skus, BUSINESS])}
    done = subprocess.run([pwsh, "-NoProfile", "-NonInteractive", "-File", str(driver)], env=env,
                          capture_output=True, text=True, timeout=120, check=False)
    assert done.returncode == 0, done.stdout + done.stderr
    # The log is a sequence of indented JSON objects.
    text, events, decoder = (run_dir / "bootstrap-log.jsonl").read_text(encoding="utf-8").strip(), [], json.JSONDecoder()
    while text:
        event, end = decoder.raw_decode(text)
        events.append(event)
        text = text[end:].lstrip()
    return json.loads(done.stdout.strip().splitlines()[-1])["assigned"], events


@pytest.mark.parametrize("allowed", [False, "false", "true", None])
def test_powershell_step_assigns_business_only_when_allowed(tmp_path, allowed):
    assigned, events = run_licence_step(tmp_path, lab_config(allowed))
    assert BUSINESS not in assigned
    assert "BUSINESS_PREMIUM" in assigned  # The other licences are still assigned.
    assert "license.cloudpc.business.skip" in [event["message"] for event in events]


def test_powershell_step_blocks_business_without_a_windows365_section(tmp_path):
    cfg = lab_config()
    del cfg["windows365"]
    assigned, _events = run_licence_step(tmp_path, cfg)
    assert BUSINESS not in assigned


def test_powershell_step_assigns_business_when_allowed(tmp_path):
    assigned, _events = run_licence_step(tmp_path, lab_config(True))
    assert assigned.count(BUSINESS) == 1


@pytest.mark.parametrize("allowed", [False, True])
def test_powershell_dry_run_plans_business_only_when_allowed(tmp_path, allowed):
    assigned, events = run_licence_step(tmp_path, lab_config(allowed), dry_run=True)
    assert assigned == []
    planned = [event["details"]["sku"] for event in events if event["message"] == "license.user.wouldAssign"]
    assert planned == ([BUSINESS] if allowed else [])
