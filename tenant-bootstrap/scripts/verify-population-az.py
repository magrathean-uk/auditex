#!/usr/bin/env python3
from __future__ import annotations

import argparse
import functools
import importlib.util
import json
import os
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import requests

GRAPH_ROOT = "https://graph.microsoft.com/v1.0"
# The smallest policy catalogue that still makes the lab an enterprise-sized one.
MINIMUM_ARTIFACT_POLICIES = {"exchange": 25, "entra": 25, "intune": 20}


def utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _safe_set(value: Any) -> set[str]:
    if value is None:
        return set()
    if isinstance(value, (list, tuple, set)):
        return {str(item) for item in value}
    return {str(value)}


class JsonlLogger:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)

    def event(self, message: str, status: str, **details: object) -> None:
        payload = {
            "time": utc_now(),
            "message": message,
            "status": status,
            "details": details,
        }
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(payload, sort_keys=True) + "\n")


class GraphClient:
    def __init__(self, logger: JsonlLogger, dry_run: bool, tenant_id: str | None = None) -> None:
        self.logger = logger
        self.dry_run = dry_run
        self.tenant_id = tenant_id
        self.session = requests.Session()
        self.session.auth = lambda request: request  # without this, requests puts a .netrc login over the token
        if dry_run:
            return
        self.session.headers.update(
            {
                "Authorization": f"Bearer {self._access_token()}",
                "Content-Type": "application/json",
            }
        )

    def _access_token(self) -> str:
        env_token = os.environ.get("AZURE_ACCESS_TOKEN")
        if env_token:
            self.logger.event("auth.token.source", "success", source="AZURE_ACCESS_TOKEN", hint="env")
            return env_token
        command = [
            "az",
            "account",
            "get-access-token",
            "--resource",
            "https://graph.microsoft.com",
            "--query",
            "accessToken",
            "--output",
            "tsv",
        ]
        if self.tenant_id:
            command[3:3] = ["--tenant", self.tenant_id]
        proc = subprocess.run(
            command,
            check=True,
            capture_output=True,
            text=True,
            timeout=60,
        )
        token = proc.stdout.strip()
        if not token:
            raise RuntimeError("Azure CLI did not return a Graph access token.")
        self.logger.event("auth.token.source", "success", source="azure_cli", command="az account get-access-token")
        return token

    def access_token(self) -> str:
        return str(self.session.headers.get("Authorization", "")).removeprefix("Bearer ").strip()

    def organization_for_tenant_check(self) -> dict:
        """Read-only GET of /organization; an error body is never logged or raised, only the status."""
        response = self.session.request("GET", f"{GRAPH_ROOT}/organization?$select=id", timeout=60)
        self.logger.event("graph.request", "success" if response.ok else "error", method="GET",
                          path="/organization?$select=id", statusCode=response.status_code)
        if not response.ok:
            raise RuntimeError(f"tenant check failed: HTTP {response.status_code}")
        try:
            return response.json()
        except ValueError:
            return {}

    def request(
        self,
        method: str,
        path: str,
        *,
        payload: dict | None = None,
        allow_failure: bool = False,
    ) -> dict:
        if self.dry_run:
            self.logger.event("graph.would_request", "success", method=method, path=path)
            if method.upper() != "GET":
                return {}
            return {"value": []}

        url = path if path.startswith("http://") or path.startswith("https://") else f"{GRAPH_ROOT}{path}"
        response = self.session.request(method, url, json=payload, timeout=120)
        if response.status_code in {200, 201, 204, 202}:
            if response.status_code == 204:
                return {}
            try:
                body = response.json()
            except ValueError:
                body = {"raw": response.text}
            self.logger.event(
                "graph.request",
                "success",
                method=method,
                path=path,
                statusCode=response.status_code,
            )
            return body

        if not allow_failure:
            self.logger.event(
                "graph.request",
                "error",
                method=method,
                path=path,
                statusCode=response.status_code,
                body=response.text[:2000],
            )
            raise RuntimeError(f"{method} {path} failed: {response.status_code} {response.text}")

        self.logger.event(
            "graph.request",
            "warn",
            method=method,
            path=path,
            statusCode=response.status_code,
            body=response.text[:2000],
            allowedFailure=True,
        )
        return {"statusCode": response.status_code, "error": response.text}

    def iter_pages(self, path: str):
        next_url = path
        while next_url:
            body = self.request("GET", next_url)
            if not isinstance(body, dict):
                return
            yield from body.get("value", [])
            next_url = body.get("@odata.nextLink")


def _count_and_collect(client: GraphClient, path: str) -> tuple[int, list[dict[str, Any]]]:
    items: list[dict[str, Any]] = []
    for item in client.iter_pages(path):
        items.append(item)
    return len(items), items


def _count(client: GraphClient, path: str) -> int:
    return sum(1 for _ in client.iter_pages(path))


def _to_path(path: Path | str) -> Path:
    return Path(path).resolve()


def _load_module(path: Path):
    module_name = f"tenant_bootstrap_dynamic_{path.stem}_{abs(hash(path.as_posix()))%10_000_000}"
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module from {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


def _read_json(path: Path | str) -> dict:
    p = _to_path(path)
    if not p.exists():
        return {}
    return json.loads(p.read_text(encoding="utf-8"))


def _read_evidence(path: Path) -> dict:
    """Read a JSON object that another step wrote; a missing, malformed or other document is no evidence."""
    try:
        payload = _read_json(path)
    except (OSError, ValueError):
        return {}
    return payload if isinstance(payload, dict) else {}


def _parse_time(value: object) -> datetime | None:
    try:
        moment = datetime.fromisoformat(str(value))
    except ValueError:
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=UTC)


def _load_expected_definitions(cfg: dict, scripts_dir: Path, policy_root: Path) -> dict[str, object]:
    identity_module = _load_module(scripts_dir / "identity_seed_az.py")
    workload_module = _load_module(scripts_dir / "seed-workload-az.py")

    planned_users = identity_module.build_users(cfg)
    planned_groups = identity_module.build_groups(cfg)
    planned_dynamic_groups = identity_module.build_dynamic_groups(cfg)
    planned_devices = workload_module.build_device_inventory(cfg)
    managed_device_targets = {
        "phase1": workload_module.resolve_managed_device_target(cfg, phase="phase1"),
        "phase2": workload_module.resolve_managed_device_target(cfg, phase="phase2"),
        "final": workload_module.resolve_managed_device_target(cfg, phase="final"),
    }
    windows365_plan = workload_module.build_windows365_plan(cfg)
    policy_artifact_plan = workload_module.build_policy_artifact_plan(policy_root.parent)
    scenario_plan = workload_module.build_scenario_plan(cfg)

    ca_files = [path for path in (policy_root / "entra").glob("*.json") if path.is_file()]
    intune_files = [path for path in (policy_root / "intune").glob("*.json") if path.is_file()]
    exchange_files = [path for path in (policy_root / "exchange").glob("*.json") if path.is_file()]

    expected_intune_compliance = 0
    expected_intune_configuration = 0
    for policy_file in intune_files:
        policy = _read_json(policy_file)
        odata_type = str(policy.get("@odata.type", "")).lower()
        if "compliancepolicy" in odata_type:
            expected_intune_compliance += 1
        elif (
            "windowsupdateforbusinessconfiguration" in odata_type
            or (
                "configuration" in odata_type
                and "deviceenrollment" not in odata_type
                and "serviceconfiguration" not in odata_type
            )
        ):
            expected_intune_configuration += 1

    ca_policies = [(path, _read_json(path)) for path in sorted(ca_files)]

    all_users_domain = cfg.get("tenant", {}).get("tenantDomain", "")
    expected_user_upns = {f"{user.alias}@{all_users_domain}" for user in planned_users}

    return {
        "plannedUsers": planned_users,
        "plannedInternalUsers": len([user for user in planned_users if not user.is_guest]),
        "plannedGuestUsers": len([user for user in planned_users if user.is_guest]),
        "plannedStaticGroups": planned_groups,
        "plannedDynamicGroups": planned_dynamic_groups,
        "plannedDevices": planned_devices,
        "managedDeviceTargets": managed_device_targets,
        "windows365Plan": windows365_plan,
        "expectedCounts": {
            "staticGroups": len(planned_groups),
            "dynamicGroups": len(planned_dynamic_groups),
            "caPolicies": len(ca_files),
            "intuneCompliancePolicies": expected_intune_compliance,
            "intuneConfigurationPolicies": expected_intune_configuration,
            "exchangePolicies": len(exchange_files),
            "devices": len(planned_devices),
            "managedDevicesPhase1": managed_device_targets["phase1"],
            "artifactExchangePolicies": policy_artifact_plan["counts"].get("exchange", 0),
            "artifactEntraPolicies": policy_artifact_plan["counts"].get("entra", 0),
            "artifactIntunePolicies": policy_artifact_plan["counts"].get("intune", 0),
            "scenarioEvents": len(scenario_plan.get("plannedEvents", [])),
        },
        "expectedUpns": expected_user_upns,
        "tenantDomain": all_users_domain,
        "expectedTeamSourceGroups": identity_module.team_group_names(cfg),
        "expectedCaDisplayNames": [
            policy.get("displayName", path.stem)
            for path, policy in ca_policies
        ],
        "enforcedCaDisplayNames": [
            policy.get("displayName", path.stem)
            for path, policy in ca_policies
            if workload_module.ca_policy_requires_defaults_off(workload_module._normalize_ca_policy(policy))
        ],
        "policyRoot": _to_path(policy_root),
    }


def _seed_directory(run_dir: Path, stage: str, bootstrap_manifest: dict) -> Path | None:
    """Find the matching stage in either layout, using invocation IDs when the wrapper wrote one."""
    sibling = run_dir.with_name(f"{run_dir.name}-{stage}")
    run_id = bootstrap_manifest.get("bootstrapRunId")
    if not run_id:
        return sibling if sibling.is_dir() else run_dir
    steps = bootstrap_manifest.get("steps")
    if isinstance(steps, dict) and steps.get(f"skip{stage.capitalize()}") is True:
        return None
    for folder in (sibling, run_dir):
        manifest = _read_evidence(folder / f"{stage}-seed-az-manifest.json")
        if (
            manifest.get("bootstrapRunId") == run_id
            and manifest.get("runName") in (run_dir.name, sibling.name)
            and str(manifest.get("tenantId") or "").lower() == str(bootstrap_manifest.get("tenantId") or "").lower()
            and _parse_time(manifest.get("completedAt")) is not None
        ):
            return folder
    return None


def _collect_artifacts(
    run_dir: Path, bootstrap_root: Path, dry_run: bool, logger: JsonlLogger, *,
    bootstrap_manifest: dict, identity_dir: Path | None, workload_dir: Path | None,
) -> tuple[dict[str, str], list[str], str | None]:
    def artifact_path(folder: Path | None, name: str) -> str:
        return str(folder / name) if folder is not None else ""

    def read_artifact(path: str) -> dict:
        return _read_evidence(Path(path)) if path else {}

    identity_path = artifact_path(identity_dir, "identity-seed-az-manifest.json")
    workload_path = artifact_path(workload_dir, "workload-seed-az-manifest.json")
    workload_manifest = read_artifact(workload_path)
    exchange = workload_manifest.get("exchange")
    exchange_dir = None if isinstance(exchange, dict) and exchange.get("plansEnabled") is False else workload_dir
    exchange_path = artifact_path(exchange_dir, "exchange-baseline-manifest.json")
    policy_artifact_path = artifact_path(workload_dir, "enterprise-policy-artifact-plan.json")
    scenario_path = artifact_path(workload_dir, "enterprise-scenario-plan.json")

    identity_manifest = read_artifact(identity_path)
    exchange_manifest = read_artifact(exchange_path)
    policy_artifact_manifest = read_artifact(policy_artifact_path)
    scenario_manifest = read_artifact(scenario_path)

    mdm_artifact = ""
    if isinstance(workload_manifest, dict):
        mdm_artifact = workload_manifest.get("devices", {}).get("mdmArtifact", "")

    def resolve_artifact_path(value: str) -> str:
        if not value:
            return ""
        path = Path(value)
        if path.is_absolute():
            return str(path)
        candidates = [
            bootstrap_root / path,
            bootstrap_root.parent / path,
            run_dir.parent / path,
        ]
        for candidate in candidates:
            if candidate.exists():
                return str(candidate)
        return str(bootstrap_root / path)

    warnings: list[str] = []
    if not identity_manifest:
        warnings.append("identity-manifest-missing")
    if not workload_manifest:
        warnings.append("workload-manifest-missing")
    if not exchange_manifest:
        warnings.append("exchange-baseline-manifest-missing")
    if not policy_artifact_manifest:
        warnings.append("policy-artifact-plan-missing")
    if not scenario_manifest:
        warnings.append("scenario-plan-missing")

    artifacts = {
        "identityManifest": identity_path,
        "workloadManifest": workload_path,
        "exchangeManifest": exchange_path,
        "policyArtifactManifest": policy_artifact_path,
        "scenarioManifest": scenario_path,
        "mdmManifest": resolve_artifact_path(mdm_artifact),
        "bootstrapManifest": str(run_dir / "run-manifest.json") if (run_dir / "run-manifest.json").exists() else "",
        "verificationManifest": str(run_dir / "population-verification-manifest.json"),
        "verificationLog": str(run_dir / "population-verification-log.jsonl"),
    }

    if dry_run:
        logger.event("verification.artifacts", "info", mode="dry-run", runDir=str(run_dir))
    else:
        logger.event(
            "verification.artifacts",
            "info",
            hasIdentityManifest=bool(identity_manifest),
            hasWorkloadManifest=bool(workload_manifest),
            hasExchangeManifest=bool(exchange_manifest),
            hasPolicyArtifactManifest=bool(policy_artifact_manifest),
            hasScenarioManifest=bool(scenario_manifest),
            hasMdmManifest=bool(mdm_artifact),
            hasBootstrapManifest=bool(bootstrap_manifest),
        )

    for artifact_name in artifacts.values():
        if artifact_name and not _to_path(artifact_name).exists() and not artifact_name.endswith("population-verification-manifest.json"):
            warnings.append(f"artifact-not-found:{artifact_name}")

    return artifacts, warnings, mdm_artifact if isinstance(mdm_artifact, str) else None


def _count_groups_of_type(groups: list[dict[str, Any]], dynamic: bool | None = None) -> int:
    if dynamic is None:
        return len(groups)
    count = 0
    for group in groups:
        group_types = _safe_set(group.get("groupTypes"))
        is_dynamic = "DynamicMembership" in group_types
        if dynamic and is_dynamic:
            count += 1
        if not dynamic and not is_dynamic:
            count += 1
    return count


def _check(name: str, status: str, expected: object, observed: object, details: dict[str, Any] | None = None) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "name": name,
        "status": status,
        "expected": expected,
        "observed": observed,
    }
    if details is not None:
        payload["details"] = details
    return payload


def _artifact_checks(expected: dict, workload_dir: Path | None, dry_run: bool) -> list[dict[str, Any]]:
    """Compare the plans that the workload step wrote with the lab's minimum catalogue and the configured scenario days.

    A dry run compares the plans that the current configuration would give.
    """
    planned = expected["expectedCounts"]
    observed: dict[str, int | None] = {
        "exchange": planned["artifactExchangePolicies"],
        "entra": planned["artifactEntraPolicies"],
        "intune": planned["artifactIntunePolicies"],
        "scenarioEvents": planned["scenarioEvents"],
    }
    if not dry_run:
        policy_plan = _read_evidence(workload_dir / "enterprise-policy-artifact-plan.json") if workload_dir else {}
        scenario_plan = _read_evidence(workload_dir / "enterprise-scenario-plan.json") if workload_dir else {}
        observed = {name: (policy_plan.get("counts") or {}).get(name) for name in MINIMUM_ARTIFACT_POLICIES}
        observed["scenarioEvents"] = len(scenario_plan["plannedEvents"]) if "plannedEvents" in scenario_plan else None

    checks = []
    for name, minimum in {**MINIMUM_ARTIFACT_POLICIES, "scenarioEvents": planned["scenarioEvents"]}.items():
        label = f"artifacts.{name}" if name == "scenarioEvents" else f"artifacts.{name}Policies"
        count = observed[name]
        if count is None:
            checks.append(_check(label, "warn", minimum, "missing", {"reason": "this run has no plan from the workload step"}))
        else:
            checks.append(_check(label, "pass" if count >= minimum else "fail", minimum, count))
    return checks


def _membership_check(client: GraphClient, logger: JsonlLogger, name: str, group_id: str | None, upns: set[str]) -> dict[str, Any]:
    """Conditional Access exempts and targets these groups, so an empty one is as bad as a missing one."""
    members: set[str] = set()
    if group_id:
        try:
            members = {
                str(member.get("userPrincipalName") or "").lower()
                for member in client.iter_pages(f"/groups/{group_id}/members?$select=id,userPrincipalName&$top=999")
            }
        except RuntimeError as exc:
            logger.event("verification.group_members.read.skipped", "warn", check=name, reason=str(exc)[:240])
            return _check(name, "warn", len(upns), "unreadable", {"reason": "the group's members could not be read"})
    missing = sorted(upn for upn in upns if upn.lower() not in members)
    if missing:
        return _check(name, "fail", len(upns), len(upns) - len(missing), {"missing": missing})
    return _check(name, "pass", len(upns), len(upns))


def _read_managed_device_ids(client: GraphClient, logger: JsonlLogger) -> tuple[set[str] | None, str]:
    """Return the distinct managed device ids of all pages, or None and "forbidden" or "unreadable".

    One page that cannot be read makes the whole answer unavailable, because the count would be too low.
    """

    def unavailable(reason: str, problem: str = "unreadable") -> tuple[None, str]:
        logger.event("verification.managed_devices.read.skipped", "warn", reason=reason)
        return None, problem

    device_ids: set[str] = set()
    seen: set[str] = set()
    next_url: object = "/deviceManagement/managedDevices?$select=id&$top=999"
    while next_url is not None:
        if not isinstance(next_url, str) or not next_url or next_url in seen:
            return unavailable("malformed or repeated page link")
        seen.add(next_url)
        try:
            payload = client.request("GET", next_url, allow_failure=True)
        except (RuntimeError, requests.RequestException) as exc:
            return unavailable(type(exc).__name__)
        status = payload.get("statusCode") if isinstance(payload, dict) else None
        if status:
            # A refusal after a page that was read is not a token without access, only an incomplete answer.
            return unavailable(f"HTTP {status}", "forbidden" if status == 403 and len(seen) == 1 else "unreadable")
        records = payload.get("value") if isinstance(payload, dict) else None
        if not isinstance(records, list):
            return unavailable("malformed page")
        for record in records:
            device_id = record.get("id") if isinstance(record, dict) else None
            if not isinstance(device_id, str) or not device_id.strip():
                return unavailable("malformed device record")
            device_ids.add(device_id.strip().lower())
        next_url = payload.get("@odata.nextLink")
    return device_ids, ""


def _current_windows365_dir(
    run_dir: Path, tenant_id: str, run_started_at: datetime | None, bootstrap_manifest: dict,
) -> tuple[Path | None, str]:
    """Return the folder whose workload manifest says that this run recorded a Cloud PC, or None and the reason.

    The workload step writes to the run folder or to its -workload sibling. Its manifest has to name that folder and
    this tenant, come from a live run and be no older than the start of the bootstrap run. Without a known start its
    age cannot be judged, so it is no evidence.
    """
    run_dir = Path(os.path.abspath(run_dir))
    if run_started_at is None:
        run_started_at = _parse_time(bootstrap_manifest.get("startedAt"))
    if run_started_at is None:
        return None, "run-start-unknown"

    current: list[tuple[datetime, Path, dict]] = []
    run_id = bootstrap_manifest.get("bootstrapRunId")
    for folder in (run_dir, run_dir.with_name(f"{run_dir.name}-workload")):
        manifest = _read_evidence(folder / "workload-seed-az-manifest.json")
        completed_at = _parse_time(manifest.get("completedAt"))
        if (
            manifest.get("runName") == folder.name
            and str(manifest.get("tenantId") or "").lower() == tenant_id.lower()
            and manifest.get("dryRun") is False
            and (not run_id or manifest.get("bootstrapRunId") == run_id)
            and completed_at is not None
            and completed_at >= run_started_at
        ):
            current.append((completed_at, folder, manifest))
    if not current:
        return None, "no-current-workload-manifest"
    _, folder, manifest = max(current, key=lambda item: item[0])
    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, dict) or not artifacts.get("windows365Provisioning"):
        return None, "workload-run-recorded-no-cloud-pc"
    return folder, ""


def _resolve_windows365_managed_device_evidence(evidence_dir: Path | None) -> dict[str, Any]:
    payload = _read_evidence(evidence_dir / "windows365-provisioning-manifest.json") if evidence_dir else {}
    if not payload:
        return {
            "provisioningArtifactPresent": False,
            "cloudPcId": None,
            "cloudPcStatus": None,
            "managedDeviceId": None,
        }
    cloud_pc_result = payload.get("cloudPc")
    if not isinstance(cloud_pc_result, dict):
        cloud_pc_result = {}
    cloud_pc = cloud_pc_result.get("cloudPc")
    if not isinstance(cloud_pc, dict):
        cloud_pc = {}
    managed_device_id = cloud_pc.get("managedDeviceId")
    return {
        "provisioningArtifactPresent": True,
        "cloudPcId": cloud_pc.get("id"),
        "cloudPcStatus": cloud_pc.get("status") or cloud_pc_result.get("pollState"),
        "managedDeviceId": managed_device_id if isinstance(managed_device_id, str) and managed_device_id.strip() else None,
    }


@functools.cache
def _tenant_guard():
    """The named-tenant guard shared with the az seeders (code, so always next to this script)."""
    return _load_module(Path(__file__).resolve().parent / "identity_seed_az.py")


def verified_client(cfg: dict, logger: JsonlLogger) -> GraphClient:
    """Return a Graph client whose token tid and /organization id both equal the config tenant.

    Raises the guard's TenantGuardError with tenant_id_required, tenant_mismatch or tenant_check_failed.
    """
    guard = _tenant_guard()
    tenant_id = guard.configured_tenant_id(cfg)
    try:
        client = GraphClient(logger, dry_run=False, tenant_id=tenant_id)
        guard.verify_named_tenant(tenant_id, client.access_token(), client.organization_for_tenant_check)
    except guard.TenantGuardError:
        raise
    except (RuntimeError, OSError, subprocess.SubprocessError, requests.RequestException) as exc:
        raise guard.TenantGuardError("tenant_check_failed") from exc
    logger.event("tenant.verified", "success", tenantId=tenant_id)
    return client


def verify(
    cfg: dict,
    run_dir: Path,
    bootstrap_root: Path,
    *,
    dry_run: bool,
    logger: JsonlLogger,
    client: GraphClient | None = None,
    run_started_at: datetime | None = None,
) -> tuple[dict, int]:
    scripts_dir = bootstrap_root / "scripts"
    policy_root = bootstrap_root / "policies"
    expected = _load_expected_definitions(cfg, scripts_dir, policy_root)
    bootstrap_manifest = _read_evidence(run_dir / "run-manifest.json")
    if (run_id := os.environ.get("AUDITEX_BOOTSTRAP_RUN_ID")) and bootstrap_manifest.get("bootstrapRunId") != run_id:
        raise RuntimeError("The run folder no longer belongs to this bootstrap invocation.")
    identity_dir = _seed_directory(run_dir, "identity", bootstrap_manifest)
    workload_dir = _seed_directory(run_dir, "workload", bootstrap_manifest)

    checks: list[dict[str, Any]] = []
    failing = 0

    if dry_run:
        observed = {
            "users": {"internal": expected["plannedInternalUsers"], "guests": expected["plannedGuestUsers"]},
            "groups": {"total": expected["expectedCounts"]["staticGroups"] + expected["expectedCounts"]["dynamicGroups"]},
            "teams": len(expected["expectedTeamSourceGroups"]),
            "intune": {
                "compliance": expected["expectedCounts"]["intuneCompliancePolicies"],
                "configurations": expected["expectedCounts"]["intuneConfigurationPolicies"],
            },
            "ca": expected["expectedCounts"]["caPolicies"],
            "devices": {"directory": expected["expectedCounts"]["devices"], "managed": expected["expectedCounts"]["managedDevicesPhase1"]},
        }
    else:
        if client is None:
            client = verified_client(cfg, logger)
        all_users_count, all_users = _count_and_collect(client, "/users?$select=id,userPrincipalName,userType&$top=999")
        guest_users = [user for user in all_users if user.get("userType") == "Guest"]
        internal_users = [user for user in all_users if user.get("userType") != "Guest"]

        group_count, groups = _count_and_collect(
            client,
            "/groups?$select=id,displayName,groupTypes,resourceProvisioningOptions&$top=999",
        )
        group_ids = {str(group["displayName"]): group.get("id") for group in groups if group.get("displayName")}
        group_names = set(group_ids)

        required_static_groups = {g.display_name for g in expected["plannedStaticGroups"]}
        required_dynamic_groups = {g["displayName"] for g in expected["plannedDynamicGroups"]}
        missing_static = sorted(required_static_groups - group_names)
        missing_dynamic = sorted(required_dynamic_groups - group_names)

        team_groups_present = [
            name
            for name in expected["expectedTeamSourceGroups"]
            if name in group_names
        ]
        groups_with_team_resource = [
            group
            for group in groups
            if "Team" in _safe_set(group.get("resourceProvisioningOptions"))
        ]
        team_names = {group.get("displayName") for group in groups_with_team_resource}
        missing_teams = [name for name in expected["expectedTeamSourceGroups"] if name not in team_names]

        ca_count, ca_policies = _count_and_collect(
            client,
            "/identity/conditionalAccess/policies?$select=id,displayName,state&$top=999",
        )
        try:
            security_defaults = client.request("GET", "/policies/identitySecurityDefaultsEnforcementPolicy")
            security_defaults_enabled = security_defaults.get("isEnabled")
        except RuntimeError as exc:
            security_defaults_enabled = None
            logger.event("verification.security_defaults.read.skipped", "warn", reason=str(exc)[:240])
        observed_ca_names = {policy.get("displayName", "") for policy in ca_policies}
        missing_ca = [
            name
            for name in expected["expectedCaDisplayNames"]
            if name not in observed_ca_names
        ]
        enforced_ca_names = {policy.get("displayName", "") for policy in ca_policies if policy.get("state") == "enabled"}
        missing_enforced_ca = [name for name in expected["enforcedCaDisplayNames"] if name not in enforced_ca_names]

        try:
            compliance_count = _count(
                client,
                "/deviceManagement/deviceCompliancePolicies?$select=id,displayName",
            )
            compliance_visible = True
        except RuntimeError as exc:
            compliance_count = -1
            compliance_visible = False
            logger.event("verification.intune_read.skipped", "warn", policyType="deviceCompliancePolicies", reason=str(exc)[:240])

        try:
            config_count = _count(
                client,
                "/deviceManagement/deviceConfigurations?$select=id,displayName",
            )
            config_visible = True
        except RuntimeError as exc:
            config_count = -1
            config_visible = False
            logger.event("verification.intune_read.skipped", "warn", policyType="deviceConfigurations", reason=str(exc)[:240])
        devices_count = _count(client, "/devices?$select=id,displayName,operatingSystem&$top=999")
        managed_device_ids, managed_devices_problem = _read_managed_device_ids(client, logger)
        windows365_dir, windows365_unavailable = _current_windows365_dir(
            run_dir, str(cfg.get("tenant", {}).get("tenantId") or ""), run_started_at, bootstrap_manifest,
        )
        windows365_evidence = _resolve_windows365_managed_device_evidence(windows365_dir)
        if windows365_dir and not windows365_evidence["provisioningArtifactPresent"]:
            # The workload manifest names this file, so its absence or damage is a gap and not a run without a Cloud PC.
            windows365_unavailable = "cloud-pc-evidence-unreadable"
        if windows365_unavailable:
            windows365_evidence["unavailableReason"] = windows365_unavailable
            logger.event("verification.windows365_evidence.skipped", "warn", reason=windows365_unavailable)

        observed = {
            "users": {"internal": len(internal_users), "guests": len(guest_users)},
            "groups": {"total": group_count},
            "teams": {
                "expectedTeamGroupsPresent": len(team_groups_present),
                "expectedTeamGroupsWithTeam": len(expected["expectedTeamSourceGroups"]) - len(missing_teams),
                "groupsWithTeamResource": len(groups_with_team_resource),
            },
            "intune": {
                "compliance": compliance_count,
                "configurations": config_count,
            },
            "ca": {"count": ca_count},
            "securityDefaults": {"isEnabled": security_defaults_enabled},
            "windows365": windows365_evidence,
            "devices": {
                "directory": devices_count,
                "managed": -1 if managed_device_ids is None else len(managed_device_ids),
                "planned": len(expected["plannedDevices"]),
            },
        }

        if all_users_count >= expected["plannedInternalUsers"]:
            checks.append(_check("users.total", "pass", expected["plannedInternalUsers"], all_users_count))
        else:
            checks.append(_check("users.total", "fail", expected["plannedInternalUsers"], all_users_count, {"reason": "internal user count below seeded baseline"}))
            failing += 1

        if len(internal_users) >= expected["plannedInternalUsers"]:
            checks.append(_check("users.internal", "pass", expected["plannedInternalUsers"], len(internal_users)))
        else:
            checks.append(_check("users.internal", "fail", expected["plannedInternalUsers"], len(internal_users), {"reason": "internal user count below expected"}))
            failing += 1

        if len(guest_users) >= expected["plannedGuestUsers"]:
            checks.append(_check("users.guests", "pass", expected["plannedGuestUsers"], len(guest_users)))
        else:
            checks.append(_check("users.guests", "warn", expected["plannedGuestUsers"], len(guest_users), {"reason": "guest users below seeded target"}))

        observed_upns = {user.get("userPrincipalName", "") for user in all_users}
        planned_internal_aliases = {
            f"{user.alias}@{expected['tenantDomain']}"
            for user in expected["plannedUsers"]
            if not user.is_guest
        }
        required_upns = planned_internal_aliases
        missing_seed_users = sorted(required_upns - observed_upns)
        if missing_seed_users:
            checks.append(
                _check(
                    "users.requiredSeedUserUpns",
                    "warn",
                    len(required_upns),
                    len(required_upns) - len(missing_seed_users),
                    {"missing": missing_seed_users[:10]},
                )
            )
        else:
            checks.append(_check("users.requiredSeedUserUpns", "pass", len(required_upns), len(required_upns)))

        if group_count >= expected["expectedCounts"]["staticGroups"] + expected["expectedCounts"]["dynamicGroups"]:
            checks.append(_check("groups.total", "pass", expected["expectedCounts"]["staticGroups"] + expected["expectedCounts"]["dynamicGroups"], group_count))
        else:
            checks.append(_check("groups.total", "fail", expected["expectedCounts"]["staticGroups"] + expected["expectedCounts"]["dynamicGroups"], group_count, {"reason": "group count below expected"}))
            failing += 1

        if not missing_static:
            checks.append(_check("groups.static.required", "pass", len(required_static_groups), len(required_static_groups)))
        else:
            checks.append(_check("groups.static.required", "fail", len(required_static_groups), len(required_static_groups) - len(missing_static), {"missing": missing_static}))
            failing += 1

        for check_name, group_key, aliases in (
            ("groups.breakGlass.members", "breakGlass", cfg["actors"]["breakGlassUsers"]),
            ("groups.admins.members", "admins", [cfg["actors"]["namedAdmin"]]),
        ):
            members_check = _membership_check(
                client, logger, check_name, group_ids.get(cfg["groupNames"][group_key]),
                {f"{alias}@{expected['tenantDomain']}" for alias in aliases},
            )
            checks.append(members_check)
            failing += members_check["status"] == "fail"

        if not missing_dynamic:
            checks.append(_check("groups.dynamic.required", "pass", len(required_dynamic_groups), len(required_dynamic_groups)))
        else:
            checks.append(_check("groups.dynamic.required", "warn", len(required_dynamic_groups), len(required_dynamic_groups) - len(missing_dynamic), {"missing": missing_dynamic}))

        actual_static_groups = _count_groups_of_type(groups, dynamic=False)
        if actual_static_groups >= expected["expectedCounts"]["staticGroups"]:
            checks.append(_check("groups.staticCategory", "pass", expected["expectedCounts"]["staticGroups"], actual_static_groups))
        else:
            checks.append(_check("groups.staticCategory", "warn", expected["expectedCounts"]["staticGroups"], actual_static_groups, {"reason": "static group count below expected"}))

        if not missing_ca:
            checks.append(_check("security.conditionalAccess", "pass", expected["expectedCounts"]["caPolicies"], ca_count))
        else:
            checks.append(_check("security.conditionalAccess", "warn", expected["expectedCounts"]["caPolicies"], ca_count, {"missing": missing_ca}))

        if security_defaults_enabled is True and missing_ca:
            checks.append(_check("security.defaults", "warn", False, True, {"reason": "security defaults remain enabled and can block enforced conditional access policies"}))
        elif security_defaults_enabled is False and missing_enforced_ca:
            checks.append(_check("security.defaults", "fail", False, False, {"reason": "security defaults are off and enforced conditional access policies are missing", "missing": missing_enforced_ca}))
            failing += 1
        elif security_defaults_enabled is False:
            checks.append(_check("security.defaults", "pass", False, False))
        else:
            checks.append(_check("security.defaults", "warn", False, security_defaults_enabled if security_defaults_enabled is True else "unknown"))

        if not compliance_visible:
            checks.append(_check("intune.compliance", "warn", expected["expectedCounts"]["intuneCompliancePolicies"], "forbidden", {"reason": "current token lacks Intune configuration read scope"}))
        elif compliance_count >= expected["expectedCounts"]["intuneCompliancePolicies"]:
            checks.append(_check("intune.compliance", "pass", expected["expectedCounts"]["intuneCompliancePolicies"], compliance_count))
        else:
            checks.append(_check("intune.compliance", "warn", expected["expectedCounts"]["intuneCompliancePolicies"], compliance_count))

        if not config_visible:
            checks.append(_check("intune.configurations", "warn", expected["expectedCounts"]["intuneConfigurationPolicies"], "forbidden", {"reason": "current token lacks Intune configuration read scope"}))
        elif config_count >= expected["expectedCounts"]["intuneConfigurationPolicies"]:
            checks.append(_check("intune.configurations", "pass", expected["expectedCounts"]["intuneConfigurationPolicies"], config_count))
        else:
            checks.append(_check("intune.configurations", "warn", expected["expectedCounts"]["intuneConfigurationPolicies"], config_count))

        if observed["teams"]["expectedTeamGroupsPresent"] == len(expected["expectedTeamSourceGroups"]):
            checks.append(_check("teams.seedGroups", "pass", len(expected["expectedTeamSourceGroups"]), observed["teams"]["expectedTeamGroupsPresent"]))
        else:
            checks.append(_check("teams.seedGroups", "warn", len(expected["expectedTeamSourceGroups"]), observed["teams"]["expectedTeamGroupsPresent"], {"missing": sorted(set(expected["expectedTeamSourceGroups"]) - set(team_groups_present))}))

        checks.append(_check(
            "teams.discovered",
            "warn" if missing_teams else "pass",
            len(expected["expectedTeamSourceGroups"]),
            observed["teams"]["expectedTeamGroupsWithTeam"],
            {"missing": sorted(missing_teams)} if missing_teams else None,
        ))

        if observed["devices"]["directory"] >= expected["expectedCounts"]["devices"]:
            checks.append(_check("devices.directory", "pass", expected["expectedCounts"]["devices"], observed["devices"]["directory"]))
        else:
            checks.append(_check("devices.directory", "warn", expected["expectedCounts"]["devices"], observed["devices"]["directory"], {"reason": "directory device creation is informational only; real device success is measured by managed devices and Windows 365 / enrollment readiness"}))

        managed_target = expected["expectedCounts"]["managedDevicesPhase1"]
        cloud_pc_managed_device_id = windows365_evidence.get("managedDeviceId")
        if cloud_pc_managed_device_id:
            checks.append(
                _check(
                    "devices.w365Managed",
                    "pass" if managed_target <= 1 else "warn",
                    managed_target,
                    1,
                    {
                        "cloudPcId": windows365_evidence.get("cloudPcId"),
                        "cloudPcStatus": windows365_evidence.get("cloudPcStatus"),
                        "managedDeviceId": cloud_pc_managed_device_id,
                        "source": "windows365-provisioning-manifest",
                    },
                )
            )
        elif windows365_evidence.get("provisioningArtifactPresent"):
            checks.append(
                _check(
                    "devices.w365Managed",
                    "warn",
                    managed_target,
                    0,
                    {"reason": "cloud pc provisioning artifact exists but no managedDeviceId is recorded"},
                )
            )

        if managed_device_ids is not None and len(managed_device_ids) >= managed_target:
            checks.append(_check("devices.managed", "pass", managed_target, len(managed_device_ids)))
        elif cloud_pc_managed_device_id:
            # The Cloud PC can be in the endpoint's answer too, so it counts by its id and not as one more device.
            known_devices = len((managed_device_ids or set()) | {cloud_pc_managed_device_id.strip().lower()})
            checks.append(
                _check(
                    "devices.managed",
                    "pass" if known_devices >= managed_target else "warn",
                    managed_target,
                    known_devices,
                    {
                        "reason": (
                            f"managed devices endpoint {managed_devices_problem}; using Cloud PC provisioning artifact"
                            if managed_device_ids is None
                            else "managed devices endpoint returned fewer results than expected; Cloud PC provisioning artifact added"
                        ),
                        "cloudPcId": windows365_evidence.get("cloudPcId"),
                        "managedDeviceId": cloud_pc_managed_device_id,
                    },
                )
            )
        elif managed_device_ids is None:
            reason = (
                "managed devices endpoint not visible with current token"
                if managed_devices_problem == "forbidden"
                else "managed devices could not be read in full"
            )
            checks.append(_check("devices.managed", "warn", managed_target, managed_devices_problem, {"reason": reason}))
        else:
            checks.append(_check("devices.managed", "warn", managed_target, len(managed_device_ids)))

    if dry_run:
        checks.extend(
            [
                _check("users.total", "pass", expected["plannedInternalUsers"] + expected["plannedGuestUsers"], observed["users"]["internal"] + observed["users"]["guests"]),
                _check("users.internal", "pass", expected["plannedInternalUsers"], observed["users"]["internal"]),
                _check("users.guests", "pass", expected["plannedGuestUsers"], observed["users"]["guests"]),
                _check(
                    "groups.total",
                    "pass",
                    expected["expectedCounts"]["staticGroups"] + expected["expectedCounts"]["dynamicGroups"],
                    observed["groups"]["total"],
                ),
                _check(
                    "security.conditionalAccess",
                    "pass",
                    expected["expectedCounts"]["caPolicies"],
                    expected["expectedCounts"]["caPolicies"],
                ),
                _check("intune.compliance", "pass", expected["expectedCounts"]["intuneCompliancePolicies"], expected["expectedCounts"]["intuneCompliancePolicies"]),
                _check("intune.configurations", "pass", expected["expectedCounts"]["intuneConfigurationPolicies"], expected["expectedCounts"]["intuneConfigurationPolicies"]),
                _check("devices.directory", "pass", expected["expectedCounts"]["devices"], observed["devices"]["directory"]),
                _check("devices.managed", "pass", expected["expectedCounts"]["managedDevicesPhase1"], observed["devices"]["managed"]),
            ]
        )

    artifact_checks = _artifact_checks(expected, workload_dir, dry_run)
    checks.extend(artifact_checks)
    failing += sum(check["status"] == "fail" for check in artifact_checks)

    artifacts, warnings, _ = _collect_artifacts(
        run_dir, bootstrap_root, dry_run, logger,
        bootstrap_manifest=bootstrap_manifest, identity_dir=identity_dir, workload_dir=workload_dir,
    )
    for warning in warnings:
        checks.append(_check("artifacts." + warning.split(":")[0], "warn", True, False, {"note": warning}))

    manifest = {
        "runName": run_dir.name,
        "tenantId": cfg.get("tenant", {}).get("tenantId", ""),
        "tenantDomain": cfg.get("tenant", {}).get("tenantDomain", ""),
        "dryRun": dry_run,
        "generatedAt": utc_now(),
        "checks": checks,
        "observed": observed if not dry_run else {"dryRun": True, "expectedBased": {"totalUsers": expected["plannedInternalUsers"] + expected["plannedGuestUsers"]}},
        "expected": {
            "plannedUsers": expected["plannedInternalUsers"] + expected["plannedGuestUsers"],
            "plannedInternalUsers": expected["plannedInternalUsers"],
            "plannedGuestUsers": expected["plannedGuestUsers"],
            "requiredStaticGroups": expected["expectedCounts"]["staticGroups"],
            "requiredDynamicGroups": expected["expectedCounts"]["dynamicGroups"],
            "requiredCaPolicies": expected["expectedCounts"]["caPolicies"],
            "requiredIntuneCompliancePolicies": expected["expectedCounts"]["intuneCompliancePolicies"],
            "requiredIntuneConfigurationPolicies": expected["expectedCounts"]["intuneConfigurationPolicies"],
            "requiredDirectoryDevices": expected["expectedCounts"]["devices"],
            "requiredManagedDevicesPhase1": expected["expectedCounts"]["managedDevicesPhase1"],
            "requiredTeamGroups": len(expected["expectedTeamSourceGroups"]),
            "requiredArtifactExchangePolicies": expected["expectedCounts"]["artifactExchangePolicies"],
            "requiredArtifactEntraPolicies": expected["expectedCounts"]["artifactEntraPolicies"],
            "requiredArtifactIntunePolicies": expected["expectedCounts"]["artifactIntunePolicies"],
            "requiredScenarioEvents": expected["expectedCounts"]["scenarioEvents"],
        },
        "artifacts": artifacts,
        "status": "failed" if failing > 0 else "completed",
    }
    return manifest, failing


def _started_at(value: str) -> datetime:
    moment = _parse_time(value)
    if moment is None:
        raise argparse.ArgumentTypeError("not an ISO 8601 time")
    return moment


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Verify tenant population after bootstrap seeding.", allow_abbrev=False)
    parser.add_argument("--config", type=Path, default=(Path(__file__).resolve().parent.parent / "config.example.json"))
    parser.add_argument("--run-name", required=True)
    parser.add_argument("--run-dir", type=Path, default=None, help="Bootstrap run directory to validate")
    parser.add_argument(
        "--run-started-at", type=_started_at, default=None,
        help="ISO time at which this run began (default: startedAt in run-manifest.json). Cloud PC evidence that is older, "
        "or any when neither is known, is ignored",
    )
    parser.add_argument("--bootstrap-root", type=Path, default=(Path(__file__).resolve().parent.parent))
    parser.add_argument("--dry-run", action="store_true")
    return parser


def main(argv: list[str]) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    cfg = json.loads(args.config.read_text(encoding="utf-8"))
    bootstrap_root = args.bootstrap_root.resolve()
    if args.run_dir is None:
        run_dir = bootstrap_root / "runs" / args.run_name
    else:
        run_dir = args.run_dir

    run_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    log_path = run_dir / "population-verification-log.jsonl"
    manifest_path = run_dir / "population-verification-manifest.json"
    logger = JsonlLogger(log_path)

    logger.event("verification.started", "started", runName=args.run_name, dryRun=args.dry_run, bootstrapRoot=str(bootstrap_root))
    client = None
    if not args.dry_run:
        guard = _tenant_guard()
        try:
            client = verified_client(cfg, logger)
        except guard.TenantGuardError as exc:
            refused = {
                "runName": run_dir.name,
                "tenantId": cfg.get("tenant", {}).get("tenantId", ""),
                "dryRun": False,
                "generatedAt": utc_now(),
                "status": "failed",
                "error": exc.reason,
            }
            manifest_path.write_text(json.dumps(refused, indent=2, sort_keys=True), encoding="utf-8")
            logger.event("verification.refused", "error", reason=exc.reason)
            print(f"verify-population-az: refused before any read: {exc.reason}", file=sys.stderr)
            return 1
    manifest, failing = verify(
        cfg, run_dir=run_dir, bootstrap_root=bootstrap_root, dry_run=args.dry_run, logger=logger, client=client,
        run_started_at=args.run_started_at,
    )
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
    logger.event("verification.completed", "finished", runName=args.run_name, failures=failing)
    print(json.dumps(manifest, indent=2, sort_keys=True))
    return 1 if failing > 0 else 0


if __name__ == "__main__":
    os.umask(0o077)  # the logs and manifests name the tenant's users
    raise SystemExit(main(__import__("sys").argv[1:]))
