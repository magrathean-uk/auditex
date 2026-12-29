"""Synthetic bundle tests; no tenant calls, shell providers or held-out data."""
from __future__ import annotations

import json
import lzma
import os
from collections import Counter
from copy import deepcopy
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path

import pytest

from auditex import scuba_adapters_aad as aad
from auditex import scuba_projection as projection
from azure_tenant_audit.collection_markers import NOT_COLLECTED
from azure_tenant_audit.external_sharing import ENUM_NAME_KEYS
from azure_tenant_audit.run_files import UnsafeRunFileError
from azure_tenant_audit.scuba_assessment import validate_explainer, value_rule_verdict

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests/fixtures/scuba-adapters-aad"
SCUBA = Path(os.environ["AUDITEX_TEST_SCUBAGEAR"]) if os.environ.get("AUDITEX_TEST_SCUBAGEAR") else None
RISK_PATH = "schemas/RiskyAppPermissions.json"
TENANT = "11111111-1111-4111-8111-111111111111"

# Pack-only fields deliberately omitted at every round trip, including nested
# free text and target display names. Everything else is selected explicitly.
PACK_ONLY_DROPPED = {
    "authentication_method": "policy metadata; configuration fields except Id/State; Authenticator fields except IsSoftwareOathEnabled and the two context blocks; target fields except Id",
    "directory_settings": "group fields except Id/DisplayName/TemplateId/Values; values other than EnableAdminConsentRequests; value fields except Name/Value",
    "domain_settings": "IsDefault, IsInitial, PasswordNotificationWindowInDays, SupportedServices and all fields outside the five rule fields",
    "default_app_management_policy": "IsOverridden and other policy metadata; scope fields except PasswordCredentials/KeyCredentials; entry fields except RestrictionType/State/RestrictForAppsCreatedAfterDateTime/MaxLifetime",
    "app_management_policies": "Description and other policy metadata; entry metadata; AppliesTo fields except Id",
    "risky_delegated_permission_classifications": "all fields except ObjectId/AppId/DisplayName/RiskyPermClassifications; classification metadata and non-risky or non-low entries",
    "conditional_access_policies": "policy Id and metadata; Users.IncludeGroups/IncludeGuestsOrExternalUsers; SessionControls; nested id/displayName; unrecognised fields",
    "SPO_tenant": "all fields outside the ten validated settings; absent and invalid settings are omitted",
}


def write(root, path, payload):
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(payload) + "\n")


def graph(value):
    if isinstance(value, dict):
        return {k[0].lower() + k[1:]: graph(v) for k, v in value.items()}
    if isinstance(value, list):
        return [graph(v) for v in value]
    return value


def operation(root, collector, name, rows, *, singleton=False, **metadata):
    path = root / f"raw/{collector}.json"
    payload = json.loads(path.read_text()) if path.exists() else {}
    payload[name] = {**(rows if singleton else {"value": rows}), "status": "ok", **metadata}
    write(root, f"raw/{collector}.json", payload)


def bundle(root):
    result = projection.Bundle(root, 250_000, 256 * 1024 * 1024, 10_000)
    result.manifest = json.loads((root / "run-manifest.json").read_text())
    return result


@pytest.fixture
def run(tmp_path, monkeypatch):
    monkeypatch.setattr(projection, "AREA_ADAPTER_MODULES", ("auditex.scuba_adapters_aad",))
    write(tmp_path, "run-manifest.json", {"run_id": "synthetic-run", "platform": "m365", "tenant_id": TENANT})
    return tmp_path


def pick(row, fields):
    if not isinstance(row, dict):
        raise ValueError("object required")
    return {k: deepcopy(row[k]) for k in fields if k in row}


ENTRY = ("RestrictionType", "State", "RestrictForAppsCreatedAfterDateTime", "MaxLifetime")


def expected_scope(scope, custom=False):
    if scope is None:
        return None
    result = {}
    for key, entries in pick(scope, ("PasswordCredentials", "KeyCredentials")).items():
        if entries is None:
            result[key] = None
            continue
        if not isinstance(entries, list):
            raise ValueError("credential list required")
        result[key] = []
        for entry in entries:
            item = pick(entry, ENTRY)
            if custom:
                targets = entry["AppliesTo"]
                if not isinstance(targets, list) or any(not isinstance(t, dict) or not isinstance(t.get("Id"), str) for t in targets):
                    raise ValueError("target ids required")
                item["AppliesTo"] = [pick(t, ("Id",)) for t in targets]
            result[key].append(item)
    return result


def expected(section, value):
    if not isinstance(value, list) or any(not isinstance(r, dict) for r in value):
        raise ValueError("list of objects required")
    if section == "authentication_method":
        if len(value) != 1:
            raise ValueError("singleton required")
        row = value[0]
        policy = pick(row["authentication_method_policy"], ("PolicyMigrationState",))
        if not isinstance(policy.get("PolicyMigrationState"), str):
            raise ValueError("migration state required")
        configs = row["authentication_method_feature_settings"]
        if not isinstance(configs, list) or any(not isinstance(c, dict) for c in configs):
            raise ValueError("configuration list required")
        items = []
        for c in configs:
            if not isinstance(c.get("Id"), str):
                continue
            item = pick(c, ("Id", "State"))
            if c["Id"] == "MicrosoftAuthenticator":
                item.update(pick(c, ("IsSoftwareOathEnabled",)))
                if "FeatureSettings" in c:
                    fs = c["FeatureSettings"]
                    if fs is None:
                        item["FeatureSettings"] = None
                    else:
                        fields = pick(fs, ("DisplayAppInformationRequiredState", "DisplayLocationInformationRequiredState"))
                        for k, block in fields.items():
                            if block is None:
                                continue
                            fields[k] = pick(block, ("State", "IncludeTarget", "ExcludeTarget"))
                            for target in ("IncludeTarget", "ExcludeTarget"):
                                if target in fields[k] and fields[k][target] is not None:
                                    fields[k][target] = pick(fields[k][target], ("Id",))
                        item["FeatureSettings"] = fields
            items.append(item)
        return [{"authentication_method_policy": policy, "authentication_method_feature_settings": items}]
    if section == "directory_settings":
        result = []
        for row in value:
            if not isinstance(row.get("Values"), list):
                raise ValueError("settings list required")
            item = pick(row, ("Id", "DisplayName", "TemplateId"))
            item["Values"] = [pick(v, ("Name", "Value")) for v in row["Values"]
                              if isinstance(v, dict) and v.get("Name") == "EnableAdminConsentRequests"]
            result.append(item)
        return result
    if section == "domain_settings":
        return [pick(row, ("Id", "IsVerified", "AuthenticationType", "IsRoot", "PasswordValidityPeriodInDays")) for row in value]
    if section in {"default_app_management_policy", "app_management_policies"}:
        custom = section == "app_management_policies"
        if not custom and len(value) != 1:
            raise ValueError("singleton required")
        result = []
        for row in value:
            item = pick(row, ("Id", "DisplayName", "IsEnabled"))
            if not custom:
                item.setdefault("IsEnabled", None)  # a run that did not read the switch says so
            if custom and not isinstance(item.get("Id"), str):
                raise ValueError("policy id required")
            for key in (("Restrictions",) if custom else ("ApplicationRestrictions", "ServicePrincipalRestrictions")):
                if key in row:
                    item[key] = expected_scope(row[key], custom)
            result.append(item)
        return result
    if section == "risky_delegated_permission_classifications":
        return [pick(row, ("ObjectId", "AppId", "DisplayName", "RiskyPermClassifications")) for row in value]
    if section == "SPO_tenant":
        if len(value) != 1:
            raise ValueError("singleton required")
        item = pick(value[0], ("SharingCapability", "SharingDomainRestrictionMode", "ODBSharingCapability"))
        if "SharingCapability" not in item or any(type(v) is not int or v not in ENUM_NAME_KEYS[k] for k, v in item.items()):
            raise ValueError("Graph capability required")
        return [item]
    if section == "conditional_access_policies":
        return expected_ca(value)
    raise ValueError(section)


CA_LISTS = {"IncludeApplications", "ExcludeApplications", "IncludeUserActions", "ClientAppTypes", "SignInRiskLevels",
            "UserRiskLevels", "IncludeAgentIdServicePrincipals", "IncludeUsers", "ExcludeUsers", "IncludeRoles", "ExcludeRoles",
            "ExcludeGroups", "BuiltInControls", "TermsOfUse", "CustomAuthenticationFactors", "IncludeAuthenticationContextClassReferences", "IncludeLocations", "ExcludeLocations",
            "IncludePlatforms", "ExcludePlatforms", "ServicePrincipalRiskLevels", "InsiderRiskLevels"}
CA_FIELDS = {"DisplayName": None, "State": None,
             "Conditions": {"Applications": {k: None for k in ("IncludeApplications", "ExcludeApplications", "IncludeUserActions", "ApplicationFilter", "IncludeAuthenticationContextClassReferences")},
                            "AuthenticationFlows": {"TransferMethods": None}, "ClientApplications": None,
                            "Users": {**{k: None for k in ("IncludeUsers", "ExcludeUsers", "IncludeRoles", "ExcludeRoles", "ExcludeGroups")},
                                      "ExcludeGuestsOrExternalUsers": {"GuestOrExternalUserTypes": None, "ExternalTenants": {"MembershipKind": None}}},
                            **{k: None for k in ("ClientAppTypes", "SignInRiskLevels", "UserRiskLevels", "AgentIdRiskLevels", "Devices", "DeviceStates", "ServicePrincipalRiskLevels", "InsiderRiskLevels")},
                            "Locations": {"IncludeLocations": None, "ExcludeLocations": None},
                            "Platforms": {"IncludePlatforms": None, "ExcludePlatforms": None}},
             "GrantControls": {"BuiltInControls": None, "Operator": None, "AuthenticationStrength": {"AllowedCombinations": None},
                               "TermsOfUse": None, "CustomAuthenticationFactors": None}}


def expected_ca(value):
    def select(row, fields):
        if not isinstance(row, dict):
            raise ValueError("CA object required")
        result = {}
        for key, child in fields.items():
            if key not in row:
                continue
            val = row[key]
            result[key] = select(val, child) if child is not None and val is not None else deepcopy(val)
            if key in CA_LISTS and val is None:
                result[key] = []
        return result
    return [select(row, CA_FIELDS) for row in value]


def raw_contract(section, value):
    """Invert only fields a correct collector can produce, without inventing ids."""
    clean = expected(section, value)
    if section == "authentication_method":
        item = value[0]
        return [("auth_methods", "authenticationMethodsPolicy", graph(item["authentication_method_policy"]), True),
                ("auth_methods", "authenticationMethodConfigurations", graph(item["authentication_method_feature_settings"]), False)]
    if section == "directory_settings":
        return [("consent_policy", "directorySettings", graph(value), False)]
    if section == "domain_settings":
        return [("identity", "domains", graph(value), False)]
    if section == "default_app_management_policy":
        return [("consent_policy", "defaultAppManagementPolicy", graph(value[0]), True)]
    if section == "app_management_policies":
        policies, fanout = [], []
        for policy in value:
            raw = graph(policy)
            targets = None
            for entries in (raw.get("restrictions") or {}).values():
                for entry in entries or []:
                    mine = entry.pop("appliesTo")
                    if targets is not None and mine != targets:
                        raise ValueError("fan-out must be the same in every entry")
                    targets = mine
            if targets is None:
                raise ValueError("no exported fan-out to invert")
            policies.append(raw)
            fanout.append({"policyId": raw["id"], "appliesTo": targets, "appliesToTruncated": False})
        return [("consent_policy", "appManagementPolicies", policies, False),
                ("consent_policy", "appManagementPolicyAppliesTo", fanout, False)]
    if section == "risky_delegated_permission_classifications":
        data = json.loads((ROOT / "configs/risky-delegated-permissions.json").read_text())
        rows = []
        for row in clean:
            resource = data["resources"][row["AppId"]]
            by_name = {v["Name"]: k for k, v in data["permissions"][resource]["Delegated"].items()}
            names = row["RiskyPermClassifications"]
            if not isinstance(names, list) or not names:
                raise ValueError("classification names required")
            rows.append({"servicePrincipalId": row["ObjectId"], "appId": row["AppId"], "displayName": row["DisplayName"],
                         "classifications": [{"permissionId": by_name[n], "permissionName": n, "classification": "low"} for n in names]})
        return [("app_consent", "delegatedPermissionClassifications", rows, False)]
    if section == "SPO_tenant":
        return [("sharepoint_access", "sharePointSettings", graph(clean), False)]
    if section == "conditional_access_policies":
        return [("conditional_access", "conditionalAccessPolicies", graph(value), False)]
    raise ValueError(section)


def vectors():
    path = FIXTURES / "vectors-aad.jsonl.xz"
    if not path.exists():
        path = FIXTURES / "vectors-aad.jsonl"
    if not path.exists():
        return []
    text = lzma.decompress(path.read_bytes()).decode() if path.suffix == ".xz" else path.read_text()
    return [json.loads(line) for line in text.splitlines()]


@pytest.mark.parametrize("vector", vectors(), ids=lambda r: r["vector_id"])
def test_vector_round_trip(run, vector):
    for section, pack in vector["sections"].items():
        for collector, name, raw, singleton in raw_contract(section, pack):
            operation(run, collector, name, raw, singleton=singleton)
        # PD-1 permits retries only for incomplete_shape. An explicitly complete
        # empty normalised summary gets the legacy adapter to that shape gate.
        if section == "SPO_tenant":
            write(run, "normalized/sharepoint_tenant_settings.json", {"records": [], "status": "ok"})
    result = projection.project_run(run)
    for section, pack in vector["sections"].items():
        assert result.rule_sections[section] == expected(section, pack)
        if section in aad.ADAPTERS:
            assert result[section] == NOT_COLLECTED
            assert result.report["sections"][section]["reason"] == "incomplete_shape"


def test_fixture_origins_and_selection():
    rows = vectors()
    assert rows
    assert len({r["vector_id"] for r in rows}) == len(rows)
    assert all(r["source_kind"] in {"constructed", "pack-train", "pack-validation", "packlic-train"} for r in rows)
    assert all(r["split"] in {None, "train", "validation"} for r in rows)
    assert max(Counter((r["policy"], r["rule_cell"]) for r in rows).values()) <= 6
    assert all("@" not in json.dumps(r["sections"]) and "example.com" not in json.dumps(r).lower()
               and "contoso" not in json.dumps(r).lower() for r in rows)
    assert all(isinstance(d.get("Id"), str) and d["Id"].endswith(".invalid")
               for r in rows for d in r["sections"].get("domain_settings", []))
    meta = json.loads((FIXTURES / "README.md").read_text().split("```json\n")[1].split("```", 1)[0])
    path = next(FIXTURES.glob("vectors-aad.jsonl*"))
    assert sha256(path.read_bytes()).hexdigest() == meta["fixture_sha256"]
    assert len(rows) == meta["rows"]
    assert all(r["source_file"].startswith("constructed by ") if r["source_kind"] == "constructed"
               else r["source_file"].startswith("20261030-oracle-pack-v10/") for r in rows)


RAW = {
    "authentication_method": [("auth_methods", "authenticationMethodsPolicy", {"policyMigrationState": "migrationComplete"}, True),
                              ("auth_methods", "authenticationMethodConfigurations", [{"id": "Sms", "state": "disabled"}], False)],
    "directory_settings": [("consent_policy", "directorySettings", [{"id": "settings", "values": [{"name": "EnableAdminConsentRequests", "value": "true"}]}], False)],
    "domain_settings": [("identity", "domains", [{"id": "example.invalid", "isVerified": True, "authenticationType": "Managed", "isRoot": True}], False)],
    "default_app_management_policy": [("consent_policy", "defaultAppManagementPolicy", {"id": "default", "applicationRestrictions": None}, True)],
    "app_management_policies": [("consent_policy", "appManagementPolicies", [{"id": "policy1", "restrictions": {"passwordCredentials": [{"restrictionType": "passwordLifetime", "maxLifetime": None}]}}], False),
                                ("consent_policy", "appManagementPolicyAppliesTo", [{"policyId": "policy1", "appliesTo": [{"id": "app1", "displayName": "discarded"}], "appliesToTruncated": False}], False)],
    "risky_delegated_permission_classifications": [("app_consent", "delegatedPermissionClassifications", [], False)],
}


def seed(run, section):
    for collector, name, raw, singleton in RAW[section]:
        operation(run, collector, name, deepcopy(raw), singleton=singleton)


@pytest.mark.parametrize("section", RAW)
def test_stage_a_projects_to_rules_only(run, section):
    seed(run, section)
    result = projection.project_run(run)
    assert result.rule_sections[section] != NOT_COLLECTED
    assert result[section] == NOT_COLLECTED


@pytest.mark.parametrize("section,collector,name", [(s, c, n) for s, ops in RAW.items() for c, n, _, _ in ops])
@pytest.mark.parametrize("failure", ["coverage", "ledger", "partial", "item_count", "truncation"])
def test_each_source_failure_withholds(run, section, collector, name, failure):
    seed(run, section)
    if failure in {"coverage", "ledger"}:
        write(run, "coverage.json" if failure == "coverage" else "normalized/coverage_ledger.json", {"records": [
            {"collector": collector, "name": name, "status": "failed", "error_class": "permission_denied", "error": "synthetic failure"}]})
    else:
        payload = json.loads((run / f"raw/{collector}.json").read_text())
        payload[name][{"partial": "partial", "item_count": "item_count", "truncation": "sample_truncated"}[failure]] = 999 if failure == "item_count" else True
        write(run, f"raw/{collector}.json", payload)
    assert projection.project_run(run).rule_sections[section] == NOT_COLLECTED


@pytest.mark.parametrize("collector,name,section", [("identity", "domains", "domain_settings"), ("consent_policy", "directorySettings", "directory_settings"), ("consent_policy", "appManagementPolicies", "app_management_policies"), ("app_consent", "delegatedPermissionClassifications", "risky_delegated_permission_classifications")])
def test_empty_needs_complete(run, collector, name, section):
    operation(run, collector, name, [])
    assert projection.project_run(run).rule_sections[section] == []
    write(run, f"raw/{collector}.json", {name: {"value": []}})
    assert projection.project_run(run).rule_sections[section] == NOT_COLLECTED


def test_absence_null_and_minimisation(run):
    operation(run, "identity", "domains", [{"id": "example.invalid"}, {"id": "mocktenant.invalid", "passwordValidityPeriodInDays": None}])
    operation(run, "consent_policy", "directorySettings", [{"values": [{"name": "Other", "value": "private synthetic text"}, {"name": "EnableAdminConsentRequests", "value": "false", "extra": "discarded"}]}])
    operation(run, "consent_policy", "defaultAppManagementPolicy", {"applicationRestrictions": {"passwordCredentials": [{"maxLifetime": None}, {}]}, "servicePrincipalRestrictions": None}, singleton=True)
    seed(run, "app_management_policies")
    result = projection.project_run(run).rule_sections
    assert result["domain_settings"] == [{"Id": "example.invalid"}, {"Id": "mocktenant.invalid", "PasswordValidityPeriodInDays": None}]
    assert result["directory_settings"] == [{"Values": [{"Name": "EnableAdminConsentRequests", "Value": "false"}]}]
    assert result["default_app_management_policy"] == [{"IsEnabled": None, "ApplicationRestrictions": {"PasswordCredentials": [{"MaxLifetime": None}, {}]}, "ServicePrincipalRestrictions": None}]
    assert result["app_management_policies"][0]["Restrictions"]["PasswordCredentials"][0]["AppliesTo"] == [{"Id": "app1"}]


def test_restriction_scope_keeps_entries_and_targets_as_independent_copies(monkeypatch):
    entry = {"state": "enabled", "maxLifetime": {"days": [30]}}
    scope = {"passwordCredentials": [entry, entry], "keyCredentials": None}
    targets = [{"id": "synthetic-app"}]
    expected = {"State": "enabled", "MaxLifetime": {"Days": [30]}, "AppliesTo": [{"Id": "synthetic-app"}]}
    convert = aad._pascal

    def without_scope_pass(value):
        if isinstance(value, dict):
            assert {"passwordCredentials", "keyCredentials"}.isdisjoint(value)
        return convert(value)

    monkeypatch.setattr(aad, "_pascal", without_scope_pass)
    result = aad._scope(scope, targets)
    assert result == {"PasswordCredentials": [expected, expected], "KeyCredentials": None}
    first, second = result["PasswordCredentials"]
    first["MaxLifetime"]["Days"].append(7)
    first["AppliesTo"][0]["Id"] = "changed"
    assert second == expected
    assert entry == {"state": "enabled", "maxLifetime": {"days": [30]}}
    assert targets == [{"id": "synthetic-app"}]


@pytest.mark.parametrize("bad", ["missing", "truncated", "duplicate", "null", "no_policy_row"])
def test_app_fanout_must_be_complete(run, bad):
    seed(run, "app_management_policies")
    raw = json.loads((run / "raw/consent_policy.json").read_text())
    fan = raw["appManagementPolicyAppliesTo"]["value"]
    if bad == "missing":
        del raw["appManagementPolicyAppliesTo"]
    elif bad == "truncated":
        fan[0]["appliesToTruncated"] = True
    elif bad == "duplicate":
        fan.append(deepcopy(fan[0]))
    elif bad == "null":
        fan[0]["appliesTo"] = None
    else:
        fan.clear()
    write(run, "raw/consent_policy.json", raw)
    assert projection.project_run(run).rule_sections["app_management_policies"] == NOT_COLLECTED


def test_inline_configurations_only_when_operation_missing(run):
    policy = {"policyMigrationState": "migrationComplete", "authenticationMethodConfigurations": [{"id": "Sms", "state": "disabled"}]}
    operation(run, "auth_methods", "authenticationMethodsPolicy", policy, singleton=True)
    want = [{"authentication_method_policy": {"PolicyMigrationState": "migrationComplete"}, "authentication_method_feature_settings": [{"Id": "Sms", "State": "disabled"}]}]
    assert projection.project_run(run).rule_sections["authentication_method"] == want
    operation(run, "auth_methods", "authenticationMethodConfigurations", [], status="failed")
    assert projection.project_run(run).rule_sections["authentication_method"] == NOT_COLLECTED
    raw = json.loads((run / "raw/auth_methods.json").read_text())
    del raw["authenticationMethodConfigurations"]
    write(run, "raw/auth_methods.json", raw)
    write(run, "coverage.json", {"records": [{"collector": "auth_methods", "name": "authenticationMethodConfigurations", "status": "failed"}]})
    assert projection.project_run(run).rule_sections["authentication_method"] == NOT_COLLECTED


def test_authenticator_minimisation_and_null_targets(run):
    seed(run, "authentication_method")
    block = {"state": "enabled", "includeTarget": {"id": "all_users", "targetType": "group", "extra": "discarded"}, "excludeTarget": None, "other": True}
    operation(run, "auth_methods", "authenticationMethodConfigurations", [
        {"state": "enabled"}, {"id": None}, {"id": "Sms", "state": "disabled", "includeTargets": ["discarded"]},
        {"id": "MicrosoftAuthenticator", "state": "enabled", "isSoftwareOathEnabled": False,
         "featureSettings": {"displayAppInformationRequiredState": block, "displayLocationInformationRequiredState": block, "other": "discarded"}, "extra": True}])
    result = projection.project_run(run).rule_sections["authentication_method"][0]["authentication_method_feature_settings"]
    assert result[0] == {"Id": "Sms", "State": "disabled"}
    assert len(result) == 2
    assert result[1]["FeatureSettings"] == {k: {"State": "enabled", "IncludeTarget": {"Id": "all_users"}, "ExcludeTarget": None} for k in ("DisplayAppInformationRequiredState", "DisplayLocationInformationRequiredState")}


def test_legacy_policy_only_preserves_migration_without_inventing_configs(run):
    operation(run, "auth_methods", "authenticationMethodsPolicy", {"policyMigrationState": "migrationComplete"}, singleton=True)
    assert projection.project_run(run).rule_sections["authentication_method"] == [
        {"authentication_method_policy": {"PolicyMigrationState": "migrationComplete"}}]


def risk_row():
    data = json.loads((ROOT / "configs/risky-delegated-permissions.json").read_text())
    app_id = next(iter(data["resources"]))
    permissions = data["permissions"][data["resources"][app_id]]["Delegated"]
    pid = next(iter(permissions))
    return {"servicePrincipalId": "mock-sp", "appId": app_id, "displayName": "Mock resource", "classifications": [
        {"permissionId": pid, "permissionName": permissions[pid]["Name"], "classification": "low"},
        {"permissionId": pid, "permissionName": "ignored-medium", "classification": "medium"},
        {"permissionId": "not-in-list", "permissionName": "ignored-unknown", "classification": "low"}]}


def test_risky_filter_and_unknown_resource(run):
    row = risk_row()
    operation(run, "app_consent", "delegatedPermissionClassifications", [row])
    result = projection.project_run(run).rule_sections["risky_delegated_permission_classifications"]
    assert result == [{"ObjectId": "mock-sp", "AppId": row["appId"], "DisplayName": "Mock resource", "RiskyPermClassifications": [row["classifications"][0]["permissionName"]]}]
    row["appId"] = "unknown-resource"
    operation(run, "app_consent", "delegatedPermissionClassifications", [row])
    assert projection.project_run(run).rule_sections["risky_delegated_permission_classifications"] == NOT_COLLECTED


def test_missing_per_sp_read_and_failed_coverage_withholds(run):
    operation(run, "app_consent", "delegatedPermissionClassifications", [])
    write(run, "coverage.json", {"records": [{"collector": "app_consent", "name": "delegatedPermissionClassifications", "status": "failed", "error_class": "permission_denied"}]})
    assert projection.project_run(run).rule_sections["risky_delegated_permission_classifications"] == NOT_COLLECTED


def test_unreadable_vendored_data_withholds(run, monkeypatch):
    seed(run, "risky_delegated_permission_classifications")
    monkeypatch.setattr(aad, "load_json_resource", lambda *a, **k: None)
    assert projection.project_run(run).rule_sections["risky_delegated_permission_classifications"] == NOT_COLLECTED


def test_vendored_subset_equals_pinned_file():
    if SCUBA is None:
        pytest.skip("set AUDITEX_TEST_SCUBAGEAR for pinned offline comparison")
    path = SCUBA / RISK_PATH
    if not path.exists():
        pytest.skip("pinned local ScubaGear checkout absent")
    original = json.loads(path.read_text())
    vendored = json.loads((ROOT / "configs/risky-delegated-permissions.json").read_text())
    assert vendored["resources"] == original["resources"]
    assert vendored["permissions"] == {k: {"Delegated": v["Delegated"]} for k, v in original["permissions"].items()}
    assert vendored["source"]["commit"] == "2446ad723b7f55031cc02c8aca244d731d468cba"
    assert vendored["source"]["licence"] == "CC0 1.0"


def test_risky_resource_ids_match_collector_when_available():
    from azure_tenant_audit.collectors import app_consent
    if not hasattr(app_consent, "RISKY_RESOURCE_APP_IDS"):
        pytest.skip("aadsp-1 resource constant not merged")
    data = json.loads((ROOT / "configs/risky-delegated-permissions.json").read_text())
    assert set(data["resources"]) == set(app_consent.RISKY_RESOURCE_APP_IDS)


CA = {"displayName": "Mock CA", "state": "enabled", "conditions": {"applications": {"includeApplications": ["All"], "excludeApplications": [], "includeUserActions": []}, "users": {"includeUsers": ["All"], "excludeUsers": [], "excludeGroups": []}, "clientAppTypes": ["all"]}, "grantControls": {"builtInControls": ["block"], "operator": "OR", "authenticationStrength": None}}
SPO = {"SharingCapability": 2, "ODBSharingCapability": 3, "DefaultLinkPermission": 1, "DefaultSharingLinkType": 1,
       "FileAnonymousLinkType": 1, "FolderAnonymousLinkType": 1, "SharingDomainRestrictionMode": 1,
       "RequireAnonymousLinksExpireInDays": -1, "EmailAttestationRequired": True, "EmailAttestationReAuthDays": 30}
RESTRICTIONS = [{"locations": {"includeLocations": ["mock-location"], "excludeLocations": []}},
                {"platforms": {"includePlatforms": ["android"]}}, {"devices": {"deviceFilter": {"mode": "include", "rule": "device.isCompliant -eq true"}}},
                {"deviceStates": {"includeStates": ["mock-state"]}}, {"clientApplications": {"excludeServicePrincipals": ["mock-sp"]}},
                {"servicePrincipalRiskLevels": ["high"]}, {"insiderRiskLevels": ["high"]},
                {"applications": {"applicationFilter": {"mode": "include", "rule": "mock-filter"}}},
                {"applications": {"includeAuthenticationContextClassReferences": ["c1"]}}]


def with_restriction(extra):
    row = deepcopy(CA)
    for key, value in extra.items():
        if key == "applications":
            row["conditions"][key].update(value)
        else:
            row["conditions"][key] = deepcopy(value)
    return row


def without_rule_view(report, section):
    """Review R106: the report names a withheld section's rule view; everything else stays as without the variant.

    Only the toggled section's rule view is dropped (bot review wave 2, 63): another section's must still compare.
    """
    out = deepcopy(report)
    out["sections"][section].pop("rule_view", None)
    return out


def public_projection_bytes(result):
    """Only public model evidence, policy views and diagnostics may persist."""
    return {name: projection._json(value).encode("utf-8") for name, value in (
        ("model.json", dict(result)), ("views.json", result.views), ("report.json", result.report))}


@pytest.mark.parametrize("extra", RESTRICTIONS)
def test_ca_variant_changes_only_rules(run, monkeypatch, extra):
    row = with_restriction(extra)
    operation(run, "conditional_access", "conditionalAccessPolicies", [row])
    with_variant = projection.project_run(run)
    monkeypatch.setattr(aad, "RULE_VARIANTS", {})
    without = projection.project_run(run)
    assert dict(with_variant) == dict(without)
    assert without_rule_view(with_variant.report, "conditional_access_policies") == without.report
    assert with_variant.report["sections"]["conditional_access_policies"]["rule_view"] == "variant"
    assert "rule_view" not in without.report["sections"]["conditional_access_policies"]
    on, off = public_projection_bytes(with_variant), public_projection_bytes(without)
    assert {k: v for k, v in on.items() if k != "report.json"} == {k: v for k, v in off.items() if k != "report.json"}
    assert with_variant.rule_sections["conditional_access_policies"] == expected_ca([aad._pascal(row)])
    assert without.rule_sections["conditional_access_policies"] == NOT_COLLECTED
    assert with_variant.report["sections"]["conditional_access_policies"]["unsupported_conditions"]


@pytest.mark.parametrize("section,policy,cell,reason_code", [
    ("conditional_access_policies", "MS.AAD.1.1v1", "no_policy_meets", "no_policy_meets_requirement"),
    ("SPO_tenant", "MS.SHAREPOINT.1.1v1", "value_noncompliant", "setting_noncompliant"),
], ids=["conditional_access_policies", "SPO_tenant"])
def test_variant_model_serialisation_and_written_sidecars_are_byte_identical(
        run, monkeypatch, capsys, caplog, section, policy, cell, reason_code):
    from test_model_serving import case_texts

    import auditex.rule_assessment as rule_assessment

    class FixedDatetime(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime(2026, 11, 5, 0, 0, tzinfo=UTC)

    monkeypatch.setattr(rule_assessment, "datetime", FixedDatetime)
    caplog.set_level("DEBUG")
    # A recorded empty emergency-access list makes the CA config usable; an
    # unrecorded list would mask the variant's answer as section_not_collected.
    manifest = json.loads((run / "run-manifest.json").read_text())
    write(run, "run-manifest.json", {**manifest, "rule_parameters": {"break_glass_accounts": []}})
    canary = "PRIVATE CA display-name canary"
    email = "private-ca-canary@example.invalid"
    row = with_restriction(RESTRICTIONS[0])
    row["displayName"] = canary
    row["conditions"]["users"]["excludeUsers"] = [email]
    operation(run, "conditional_access", "conditionalAccessPolicies", [row])
    operation(run, "sharepoint_access", "sharePointSettings", [{**SPO, "DefaultSharingLinkType": 3}])
    write(run, "normalized/sharepoint_tenant_settings.json", {"records": [{
        "read_state": "collected", "sharing_capability": "externalUserAndGuestSharing",
        "onedrive_sharing_capability": "existingExternalUserSharingOnly"}]})
    enabled = projection.project_run(run)
    assert canary in json.dumps(enabled.rule_sections["conditional_access_policies"])
    assert email in json.dumps(enabled.rule_sections["conditional_access_policies"])
    assert all(canary not in json.dumps(value) and email not in json.dumps(value)
               for key, value in enabled.rule_sections.items() if key != "conditional_access_policies")

    def outputs(result):
        public = public_projection_bytes(result)
        # The case bytes the retired prompt writer carried, for both affected policy families.
        policies = ["MS.AAD.1.1v1", "MS.SHAREPOINT.1.1v1"]
        public["case_bytes"] = "\n".join(case_texts(run, policies)).encode()
        rule_assessment.assess_run(run, policies=policies)
        public["model_assessment.json"] = (run / "model_assessment.json").read_bytes()
        return public

    with_variant = outputs(enabled)
    # Toggle one private adapter at a time; the other policy is an unchanged control.
    monkeypatch.setattr(aad, "RULE_VARIANTS", {k: v for k, v in aad.RULE_VARIANTS.items() if k != section})
    disabled = projection.project_run(run)
    assert disabled.rule_sections[section] == NOT_COLLECTED
    assert enabled.rule_sections[section] != NOT_COLLECTED
    without = outputs(disabled)
    assessment_name = "model_assessment.json"
    assert {k: v for k, v in with_variant.items() if k not in {assessment_name, "report.json"}} == {
        k: v for k, v in without.items() if k not in {assessment_name, "report.json"}}
    on, off = (json.loads(files[assessment_name]) for files in (with_variant, without))
    # Review R106: the projection report names the variant's rule view; nothing else in it changes.
    assert on["projection"]["sections"][section]["rule_view"] == "variant"
    assert "rule_view" not in off["projection"]["sections"][section]
    assert without_rule_view(json.loads(with_variant["report.json"]), section) == without_rule_view(
        json.loads(without["report.json"]), section)
    on["projection"], off["projection"] = without_rule_view(on["projection"], section), without_rule_view(off["projection"], section)
    # Every envelope field and unaffected row must remain identical, including order.
    assert {k: v for k, v in on.items() if k not in {"policies", "totals"}} == {
        k: v for k, v in off.items() if k not in {"policies", "totals"}}
    assert [r["policy_id"] for r in on["policies"]] == [r["policy_id"] for r in off["policies"]]
    assert [r for r in on["policies"] if r["policy_id"] != policy] == [
        r for r in off["policies"] if r["policy_id"] != policy]
    on_row, off_row = (next(r for r in result["policies"] if r["policy_id"] == policy) for result in (on, off))
    # The explainer is rendered from the rule answer, so it changes with the verdict like the other answer fields.
    answer_fields = {"claims", "limitations", "recommendations", "rule_precheck", "comparison", "explainer"}
    assert {k: v for k, v in on_row.items() if k not in answer_fields} == {
        k: v for k, v in off_row.items() if k not in answer_fields}
    assert value_rule_verdict(on_row) == "not_met"
    assert value_rule_verdict(off_row) == "not_assessed"
    assert on_row.get("explainer") != off_row.get("explainer")
    if "explainer" in on_row:
        validate_explainer(on_row, on_row["explainer"])  # selected explainer matches its changed rule verdict
    on_detail, off_detail = on_row["rule_precheck"], off_row["rule_precheck"]
    assert (on_detail["cell"], on_detail["reason_code"]) == (cell, reason_code)
    assert (off_detail["cell"], off_detail["reason_code"]) == (
        "section_not_collected", "required_evidence_section_not_collected")
    changed_detail = {"cell", "reason_code", "reason_text", "section"}
    assert {k: v for k, v in on_detail.items() if k not in changed_detail} == {
        k: v for k, v in off_detail.items() if k not in changed_detail}
    on_claim = next(c for c in on_row["claims"] if c["id"] == "requirement_met")
    off_claim = next(c for c in off_row["claims"] if c["id"] == "requirement_met")
    assert (on_claim["status"], on_claim["value"]) == ("confirmed", False)
    assert (off_claim["status"], off_claim["value"]) == ("unknown", None)
    assert on_row["comparison"] == {**off_row["comparison"], "model_status": "fail"}
    assert off_row["comparison"]["model_status"] is None
    assert on["totals"] == {"answered": 2, "unknown": 0, "invalid": 0, "skipped": 0,
                            "rule_answered": 2, "scope_narrowed": 0}
    assert off["totals"] == {**on["totals"], "answered": 1, "unknown": 1}
    for files in (with_variant, without):
        for content in files.values():
            assert canary.encode() not in content and email.encode() not in content
    captured = capsys.readouterr()
    for text in (captured.out, captured.err, caplog.text):
        assert canary not in text and email not in text


@pytest.mark.parametrize("state", ["enabled", "disabled", "enabledForReportingButNotEnforced"])
@pytest.mark.parametrize("extra", [{}, {"locations": {"includeLocations": [], "excludeLocations": None}}, RESTRICTIONS[0]])
def test_ca_model_success_invariant(run, state, extra):
    row = with_restriction(extra)
    row["state"] = state
    row["conditions"]["clientAppTypes"] = None
    operation(run, "conditional_access", "conditionalAccessPolicies", [row])
    try:
        model = projection._ca(bundle(run))
    except projection.Unavailable:
        assert state == "enabled" and extra == RESTRICTIONS[0]
        return
    before = bundle(run)
    assert aad._ca_rule(before) == model
    assert not before.dropped_conditions and not before.null_lists and not before.ignored_fields


def test_ca_drops_unread_fields_and_annotations(run):
    row = with_restriction(RESTRICTIONS[0])
    row.update(sessionControls={"persistentBrowser": {"mode": "always"}}, **{"@odata.context": "discarded"})
    row["conditions"]["users"].update(includeGroups=["mock-group"], includeGuestsOrExternalUsers={"guestOrExternalUserTypes": "all"})
    row["grantControls"].update(customAuthenticationFactors=["mock-factor"], termsOfUse=["mock-terms"], id="discarded", displayName="discarded")
    operation(run, "conditional_access", "conditionalAccessPolicies", [row])
    b = bundle(run)
    value = aad._ca_rule(b)
    # Review R001: terms of use and custom controls are grant alternatives the rule must see, so they are kept.
    assert value[0]["GrantControls"]["TermsOfUse"] == ["mock-terms"]
    assert value[0]["GrantControls"]["CustomAuthenticationFactors"] == ["mock-factor"]
    assert value == expected_ca([aad._pascal(row)])
    assert not b.dropped_conditions and not b.null_lists and not b.ignored_fields


def ca_rule_answer(run, grant_extra, policy="MS.AAD.3.2v2"):
    from azure_tenant_audit.value_rules import assess
    manifest = json.loads((run / "run-manifest.json").read_text())
    write(run, "run-manifest.json", {**manifest, "rule_parameters": {"break_glass_accounts": []}})
    row = deepcopy(CA)
    row["conditions"]["users"].update(excludeRoles=[], excludeGuestsOrExternalUsers=None)
    row["grantControls"] = {"builtInControls": ["mfa"], "operator": "OR", "authenticationStrength": None, **grant_extra}
    operation(run, "conditional_access", "conditionalAccessPolicies", [row])
    record = assess(policy, projection.project_run(run).rule_sections)
    return record["verdict"], record["cell"]


@pytest.mark.parametrize("extra", ["termsOfUse", "customAuthenticationFactors"])
def test_ca_extra_grant_control_reaches_the_rule(run, extra):
    """Review R001: an all-users MFA policy that also offers terms of use (or a custom control) under OR lets a user in
    without MFA. The rule view must carry that control, so the answer is not met rather than a clean pass."""
    assert ca_rule_answer(run, {}) == ("met", "met_policy_clean")
    assert ca_rule_answer(run, {extra: ["mock-extra"]}) == ("not_met", "no_policy_meets")


@pytest.mark.parametrize("value", [["mock-extra"], {"id": "synthetic-control"}, [{"id": "synthetic-control"}],
                                   {"displayName": "Synthetic"}], ids=["strings", "id_object", "id_list", "name_object"])
def test_ca_unknown_grant_control_reaches_the_rule_as_unknown(run, value):
    """Bot review of PR #149: a control carried only by id or displayName must not be stripped to nothing."""
    assert ca_rule_answer(run, {"futureControl": value}) == ("not_assessed", "policy_field_unusable")


@pytest.mark.parametrize("path", ["conditions", "applications"])
def test_ca_unknown_populated_condition_withholds_the_rule_view(run, path):
    """Review R001: a populated condition the rule cannot read may narrow the policy; it is never silently dropped."""
    row = deepcopy(CA)
    target = row["conditions"] if path == "conditions" else row["conditions"]["applications"]
    target["futureCondition"] = ["mock-condition"]
    operation(run, "conditional_access", "conditionalAccessPolicies", [row])
    assert projection.project_run(run).rule_sections["conditional_access_policies"] == NOT_COLLECTED


@pytest.mark.parametrize("key", ["locations", "platforms"])
def test_unknown_restriction_leaf_cannot_become_unrestricted(run, key):
    row = with_restriction({key: {"futureQualifier": "mock-restriction"}})
    operation(run, "conditional_access", "conditionalAccessPolicies", [row])
    assert projection.project_run(run).rule_sections["conditional_access_policies"] == NOT_COLLECTED


def test_nested_restriction_metadata_is_dropped(run):
    row = with_restriction({"devices": {"deviceFilter": {"mode": "include", "rule": "mock-rule", "id": "discarded", "displayName": "discarded"}}})
    operation(run, "conditional_access", "conditionalAccessPolicies", [row])
    value = aad._ca_rule(bundle(run))[0]["Conditions"]["Devices"]
    assert value == {"DeviceFilter": {"Mode": "include", "Rule": "mock-rule"}}


@pytest.mark.parametrize("field,value", [("DefaultSharingLinkType", 0), ("DefaultSharingLinkType", 3), ("DefaultLinkPermission", 0), ("SharingDomainRestrictionMode", 2)])
def test_sp_closed_values_and_model_report_unchanged(run, monkeypatch, field, value):
    raw = {**SPO, field: value}
    operation(run, "sharepoint_access", "sharePointSettings", [raw])
    write(run, "normalized/sharepoint_tenant_settings.json", {"records": [{"read_state": "collected", "sharing_capability": "externalUserAndGuestSharing", "onedrive_sharing_capability": "existingExternalUserSharingOnly"}]})
    with_variant = projection.project_run(run)
    monkeypatch.setattr(aad, "RULE_VARIANTS", {})
    without = projection.project_run(run)
    assert with_variant.rule_sections["SPO_tenant"] == [raw]
    assert dict(with_variant) == dict(without)
    assert without_rule_view(with_variant.report, "SPO_tenant") == without.report
    assert with_variant.report["sections"]["SPO_tenant"]["rule_view"] == "variant"


@pytest.mark.parametrize("field,value", [
    ("EmailAttestationRequired", "yes-not-a-boolean"), ("EmailAttestationReAuthDays", -7),
    ("RequireAnonymousLinksExpireInDays", -2)])
def test_sp_variant_names_the_recognised_settings_its_rule_view_dropped(run, field, value):
    # Bot review wave 2 (55): the variant keeps the link type the model refused but drops an unusable recognised setting;
    # the report names that setting (never its value) beside rule_view, apart from the model diagnostic.
    import jsonschema

    import auditex.rule_assessment as rule_assessment
    from azure_tenant_audit.scuba_assessment import validate_assessment

    operation(run, "sharepoint_access", "sharePointSettings", [{**SPO, "DefaultSharingLinkType": 3, field: value}])
    write(run, "normalized/sharepoint_tenant_settings.json", {"records": [{
        "read_state": "collected", "sharing_capability": "externalUserAndGuestSharing",
        "onedrive_sharing_capability": "existingExternalUserSharingOnly"}]})
    result = projection.project_run(run)
    detail = result.report["sections"]["SPO_tenant"]
    assert detail["detail"] == {"field": "DefaultSharingLinkType", "kind": "unseen_enum_value", "value": 3}
    assert detail["rule_view"] == "variant"
    assert detail["rule_view_omitted_fields"] == [field]
    rule = result.rule_sections["SPO_tenant"][0]
    assert rule["DefaultSharingLinkType"] == 3 and field not in rule
    assert json.dumps(value) not in json.dumps(detail["rule_view_omitted_fields"])
    assessment = rule_assessment.assess_run(run, policies=["MS.SHAREPOINT.1.1v1"])
    assert assessment["projection"]["sections"]["SPO_tenant"]["rule_view_omitted_fields"] == [field]
    validate_assessment(assessment)
    schema = json.loads((ROOT / "schemas/model_assessment-2026-11-22.schema.json").read_text())
    jsonschema.validate(assessment, schema)
    # Only an allowlisted name, sorted, and only beside a variant rule view.
    section = assessment["projection"]["sections"]["SPO_tenant"]
    for bad in ({"rule_view_omitted_fields": ["NotARecognisedSetting"]},
                {"rule_view_omitted_fields": ["EmailAttestationRequired", "DefaultLinkPermission"]},
                {"rule_view": "adapter"}):
        tampered = deepcopy(assessment)
        tampered["projection"]["sections"]["SPO_tenant"] = {**section, **bad}
        with pytest.raises(ValueError):
            validate_assessment(tampered)
    tampered = deepcopy(assessment)
    tampered["projection"]["sections"]["SPO_tenant"] = {k: v for k, v in section.items() if k != "rule_view"}
    with pytest.raises(ValueError):
        validate_assessment(tampered)
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(tampered, schema)
    allowed = schema["$defs"]["projection_section"]["properties"]["rule_view_omitted_fields"]["items"]["enum"]
    assert allowed == list(aad.SPO_RULE_FIELDS)


def test_sp_variant_that_dropped_nothing_names_no_omitted_setting(run):
    operation(run, "sharepoint_access", "sharePointSettings", [{**SPO, "DefaultSharingLinkType": 3}])
    write(run, "normalized/sharepoint_tenant_settings.json", {"records": [{
        "read_state": "collected", "sharing_capability": "externalUserAndGuestSharing",
        "onedrive_sharing_capability": "existingExternalUserSharingOnly"}]})
    detail = projection.project_run(run).report["sections"]["SPO_tenant"]
    assert detail["rule_view"] == "variant" and "rule_view_omitted_fields" not in detail


def test_sp_graph_only_full_shell_and_model_success_invariant(run):
    graph_only = {"sharingCapability": "externalUserAndGuestSharing", "sharingDomainRestrictionMode": "blockList"}
    operation(run, "sharepoint_access", "sharePointSettings", [graph_only])
    assert aad._spo_rule(bundle(run)) == [{"SharingCapability": 2, "SharingDomainRestrictionMode": 2}]
    graph_only["oneDriveSharingCapability"] = "existingExternalUserSharingOnly"
    operation(run, "sharepoint_access", "sharePointSettings", [graph_only])
    assert aad._spo_rule(bundle(run)) == [{"SharingCapability": 2, "SharingDomainRestrictionMode": 2, "ODBSharingCapability": 3}]
    operation(run, "sharepoint_access", "sharePointSettings", [SPO])
    write(run, "normalized/sharepoint_tenant_settings.json", {"records": [{"read_state": "collected", "sharing_capability": "externalUserAndGuestSharing", "onedrive_sharing_capability": "existingExternalUserSharingOnly"}]})
    assert aad._spo_rule(bundle(run)) == projection._spo(bundle(run)) == [SPO]


@pytest.mark.parametrize("raw", [{}, {"SharingCapability": None}, {"SharingCapability": True}, {"SharingCapability": 4}, {"SharingCapability": "unknown"}])
def test_sp_gate_missing_or_invalid_withholds(run, raw):
    operation(run, "sharepoint_access", "sharePointSettings", [raw])
    with pytest.raises(projection.Unavailable):
        aad._spo_rule(bundle(run))


def test_sp_invalid_optional_fields_are_omitted(run):
    raw = {"SharingCapability": 0, "DefaultLinkPermission": True, "EmailAttestationRequired": 1,
           "RequireAnonymousLinksExpireInDays": -2, "EmailAttestationReAuthDays": -1}
    operation(run, "sharepoint_access", "sharePointSettings", [raw])
    assert aad._spo_rule(bundle(run)) == [{"SharingCapability": 0}]


def test_sp_raw_requirement_exposes_legacy_normalised_synthesis_invariant_limit(run):
    raw = {k: v for k, v in SPO.items() if k not in {"SharingCapability", "ODBSharingCapability"}}
    operation(run, "sharepoint_access", "sharePointSettings", [raw])
    write(run, "normalized/sharepoint_tenant_settings.json", {"records": [{"read_state": "collected", "sharing_capability": "externalUserAndGuestSharing", "onedrive_sharing_capability": "existingExternalUserSharingOnly"}]})
    assert projection._spo(bundle(run)) == [SPO]
    with pytest.raises(projection.Unavailable):
        aad._spo_rule(bundle(run))
    # The approved hook runs only after a legacy model withhold. A successful
    # legacy model projection still retains its normalised-derived value.
    assert projection.project_run(run).rule_sections["SPO_tenant"] == [SPO]


@pytest.mark.parametrize("metadata", [
    {"status": "failed"}, {"read_state": "failed"}, {"collection_status": "failed"}, {"complete": False},
    {"partial": True}, {"error_class": "permission_denied"}, {"resolver_error": True}, {"incomplete": True},
    {"bounded_sample": True}, {"collection_truncated": True}, {"truncation_reason": "row_limit"},
    {"@odata.nextLink": "https://example.invalid/next"},
], ids=lambda metadata: next(iter(metadata)))
def test_normalised_sp_health_failure_cannot_become_raw_rule_evidence(run, monkeypatch, metadata):
    operation(run, "sharepoint_access", "sharePointSettings", [SPO])
    write(run, "normalized/sharepoint_tenant_settings.json", {"records": [], **metadata})
    monkeypatch.setitem(aad.RULE_VARIANTS, "SPO_tenant", lambda b: pytest.fail("health failure retried"))
    result = projection.project_run(run)
    assert result.rule_sections["SPO_tenant"] == NOT_COLLECTED
    if "resolver_error" in metadata:
        assert result.report["sections"]["SPO_tenant"]["detail"] == {"field": "resolver_error", "kind": "unseen_shape"}


@pytest.mark.parametrize("section", ["conditional_access_policies", "SPO_tenant"])
@pytest.mark.parametrize("reason", ["collector_error", "ledger", "qualifier_check", "missing_artifact", "manifest_error", "platform",
                                   "bounded_sample", "collection_truncated", "sample_truncated", "manifest_coverage_gaps"])
def test_variant_never_bypasses_nonshape_failure(run, monkeypatch, section, reason):
    collector, name = ("conditional_access", "conditionalAccessPolicies") if section == "conditional_access_policies" else ("sharepoint_access", "sharePointSettings")
    operation(run, collector, name, [with_restriction(RESTRICTIONS[0]) if section == "conditional_access_policies" else SPO])
    write(run, "normalized/sharepoint_tenant_settings.json", {"records": [], "status": "ok"})
    if reason == "manifest_error":
        (run / "run-manifest.json").write_text("invalid-json")
    elif reason == "platform":
        write(run, "run-manifest.json", {"platform": "google_workspace"})
    elif reason == "missing_artifact":
        (run / f"raw/{collector}.json").unlink()
    elif reason == "manifest_coverage_gaps":
        write(run, "run-manifest.json", {"platform": "m365", "coverage_gaps": [f"{collector}.{name}"]})
    elif reason == "collector_error":
        write(run, "coverage.json", {"records": [{"collector": collector, "name": name, "status": "failed", "error_class": "permission_denied", "error": "synthetic failure"}]})
    elif reason == "ledger":
        write(run, "normalized/coverage_ledger.json", {"records": [{"collector": collector, "coverage_status": "partial",
              "diagnostics": [{"item": name}]}]})
    elif reason in {"qualifier_check", "bounded_sample", "collection_truncated", "sample_truncated"}:
        raw = json.loads((run / f"raw/{collector}.json").read_text())
        raw[name]["partial" if reason == "qualifier_check" else reason] = True
        write(run, f"raw/{collector}.json", raw)
    monkeypatch.setitem(aad.RULE_VARIANTS, section, lambda b: pytest.fail("nonshape failure retried"))
    if reason == "manifest_error":
        # A required run manifest that is not a valid root-trusted document is a fixed refusal, not an
        # optional omission that would surface as NOT_COLLECTED; the variant is never consulted.
        with pytest.raises(UnsafeRunFileError):
            projection.project_run(run)
        monkeypatch.setattr(aad, "RULE_VARIANTS", {})
        with pytest.raises(UnsafeRunFileError):
            projection.project_run(run)
        return
    enabled = projection.project_run(run)
    monkeypatch.setattr(aad, "RULE_VARIANTS", {})
    disabled = projection.project_run(run)
    assert enabled.rule_sections[section] == NOT_COLLECTED
    assert public_projection_bytes(enabled) == public_projection_bytes(disabled)
    entry = enabled.report["sections"][section]
    expected_reason = {"collector_error": "collector_error", "missing_artifact": "missing_artifact",
                       "platform": "not_applicable_to_platform"}.get(reason, "incomplete_shape")
    assert entry["reason"] == expected_reason
    fields = {"ledger": "coverage_status", "qualifier_check": "partial", "bounded_sample": "bounded_sample",
              "collection_truncated": "collection_truncated", "sample_truncated": "sample_truncated",
              "manifest_coverage_gaps": "coverage_gaps"}
    if reason in fields:
        assert entry["detail"] == {"field": fields[reason], "kind": "unseen_shape"}


@pytest.mark.parametrize("section", ["conditional_access_policies", "SPO_tenant"])
@pytest.mark.parametrize("bound", ["scan_max_bytes", "scan_max_rows", "scan_max_chunks"])
def test_variant_never_bypasses_source_scan_bounds(run, monkeypatch, section, bound):
    collector, name = (("conditional_access", "conditionalAccessPolicies") if section == "conditional_access_policies"
                       else ("sharepoint_access", "sharePointSettings"))
    row = with_restriction(RESTRICTIONS[0]) if section == "conditional_access_policies" else SPO
    write(run, "normalized/sharepoint_tenant_settings.json", {"records": [], "status": "ok"})
    limit = 1024 if bound == "scan_max_bytes" else 1
    if bound == "scan_max_chunks":
        chunks = [f"chunks/{collector}/{index}.jsonl" for index in range(2)]
        for path in chunks:
            write(run, path, row)
        operation(run, collector, name, [], chunk_files=chunks, chunk_count=2, item_count=2)
    elif bound == "scan_max_bytes":
        operation(run, collector, name, [row], **{"@odata.context": "x" * (limit * 2)})
        assert (run / "run-manifest.json").stat().st_size < limit < (run / f"raw/{collector}.json").stat().st_size
        assert (run / "normalized/sharepoint_tenant_settings.json").stat().st_size < limit
    else:
        operation(run, collector, name, [row, row])
    monkeypatch.setitem(aad.RULE_VARIANTS, section, lambda b: pytest.fail("scan failure retried"))
    enabled = projection.project_run(run, **{bound: limit})
    monkeypatch.setattr(aad, "RULE_VARIANTS", {})
    disabled = projection.project_run(run, **{bound: limit})
    assert enabled.rule_sections[section] == NOT_COLLECTED
    assert public_projection_bytes(enabled) == public_projection_bytes(disabled)
    entry = enabled.report["sections"][section]
    assert entry["reason"] == "oversize"
    assert entry["detail"] == {"field": bound, "kind": "scan_bound"}
    # The manifest parsed successfully: this failure belongs to section evidence.
    assert enabled["tenant_id"] == TENANT
    if bound == "scan_max_rows":
        assert entry["scan"]["rows"] == limit


@pytest.mark.parametrize("section", ["conditional_access_policies", "SPO_tenant"])
@pytest.mark.parametrize("detail", [
    {"field": "$", "kind": "unseen_shape"}, {"field": "future_health_marker", "kind": "unseen_shape"},
    {"field": "SharingCapability", "kind": "invalid_type"}, {"field": "SharingCapability", "kind": "unseen_shape"},
    {"field": "conditions.locations", "kind": "unexpected_field"},
])
def test_unidentified_incomplete_shape_never_retries(run, monkeypatch, section, detail):
    def refused(b):
        raise projection.Unavailable(field=detail["field"], kind=detail["kind"])

    monkeypatch.setattr(projection, "_ca" if section == "conditional_access_policies" else "_spo", refused)
    monkeypatch.setitem(aad.RULE_VARIANTS, section, lambda b: pytest.fail("unidentified shape retried"))
    result = projection.project_run(run)
    assert result.rule_sections[section] == NOT_COLLECTED
    assert result.report["sections"][section]["detail"] == detail


def test_sp_failed_read_leaves_the_complete_copy_of_the_other_collector(run):
    operation(run, "sharepoint_access", "sharePointSettings", [SPO], status="failed")
    with pytest.raises(projection.Unavailable):
        aad._spo_rule(bundle(run))
    healthy = {**SPO, "SharingCapability": 1}
    assert healthy != SPO
    operation(run, "onedrive_posture", "sharePointSettings", [healthy])
    assert aad._spo_rule(bundle(run)) == [healthy]


def test_missing_normalised_sp_file_keeps_approved_missing_artifact_gate(run):
    operation(run, "sharepoint_access", "sharePointSettings", [{"sharingCapability": 2, "sharingDomainRestrictionMode": 0}])
    result = projection.project_run(run)
    assert result.rule_sections["SPO_tenant"] == NOT_COLLECTED
    assert result.report["sections"]["SPO_tenant"]["reason"] == "missing_artifact"


def test_pascal_drops_annotations_and_copies_containers():
    value = {"outer": [{"id": "mock-id", "@odata.type": "discarded"}], "extra@odata.context": "discarded"}
    result = aad._pascal(value)
    assert result == {"Outer": [{"Id": "mock-id"}]}
    result["Outer"].append({})
    assert len(value["outer"]) == 1


# The opt-in SharePoint admin read (M08-T12) -----------------------------------------------------------

SPO_ADMIN_POLICIES = ("MS.SHAREPOINT.1.2v1", "MS.SHAREPOINT.2.1v1", "MS.SHAREPOINT.2.2v1",
                      "MS.SHAREPOINT.3.1v1", "MS.SHAREPOINT.3.2v1", "MS.SHAREPOINT.3.3v2")
GRAPH_SPO = {"SharingCapability": 2, "SharingDomainRestrictionMode": 1}
ADMIN_SPO = {k: v for k, v in SPO.items() if k not in GRAPH_SPO}


def graph_settings_only(run):
    """What Graph's sharePointSettings carries: no OneDrive level, link, expiry or attestation field."""
    operation(run, "sharepoint_access", "sharePointSettings", [GRAPH_SPO])
    write(run, "normalized/sharepoint_tenant_settings.json", {"records": [{
        "read_state": "collected", "sharing_capability": "externalUserAndGuestSharing"}]})


def spo_verdicts(run):
    import auditex.rule_assessment as rule_assessment

    rule_assessment.assess_run(run, policies=[*SPO_ADMIN_POLICIES, "MS.SHAREPOINT.1.1v1"])
    result = json.loads((run / "model_assessment.json").read_text())
    return {row["policy_id"]: value_rule_verdict(row) for row in result["policies"]}


def test_sp_admin_read_decides_the_six_rows_and_keeps_the_graph_rows(run):
    graph_settings_only(run)
    before = spo_verdicts(run)
    assert all(before[policy] == "not_assessed" for policy in SPO_ADMIN_POLICIES)
    assert before["MS.SHAREPOINT.1.1v1"] != "not_assessed"
    operation(run, "sharepoint_admin", "tenantSettings", [ADMIN_SPO], item_count=1)
    assert projection._spo(bundle(run)) == aad._spo_rule(bundle(run)) == [SPO]
    assert projection.project_run(run).rule_sections["SPO_tenant"] == [SPO]
    after = spo_verdicts(run)
    assert all(after[policy] in {"met", "not_met"} for policy in SPO_ADMIN_POLICIES), after
    assert after["MS.SHAREPOINT.1.1v1"] == before["MS.SHAREPOINT.1.1v1"]


@pytest.mark.parametrize("metadata", [
    {"status": "skipped", "reason": "sharepoint_admin_certificate_required", "section_scoped": True},
    {"status": "skipped", "reason": "sharepoint_admin_second_sign_in_required", "section_scoped": True},
    {"status": "failed", "error_class": "sharepoint_admin_access_denied"},
], ids=["secret_skip", "delegated_skip", "failed"])
def test_sp_skipped_or_failed_admin_read_keeps_the_graph_only_answers(run, metadata):
    graph_settings_only(run)
    graph_only = projection.project_run(run).rule_sections["SPO_tenant"]
    assert graph_only == [GRAPH_SPO]
    operation(run, "sharepoint_admin", "tenantSettings", [], **metadata)
    assert projection.project_run(run).rule_sections["SPO_tenant"] == graph_only
    assert aad._spo_rule(bundle(run)) == [GRAPH_SPO]


@pytest.mark.parametrize("admin", [
    {**ADMIN_SPO, "FileAnonymousLinkType": 99},
    {**ADMIN_SPO, "EmailAttestationRequired": 1},
    {**ADMIN_SPO, "DefaultSharingLinkType": 3},
], ids=["unseen_enum", "invalid_type", "outside_model_domain"])
def test_sp_invalid_admin_value_withholds_the_model_view(run, admin):
    graph_settings_only(run)
    operation(run, "sharepoint_admin", "tenantSettings", [admin], item_count=1)
    with pytest.raises(projection.Unavailable):
        projection._spo(bundle(run))


def test_sp_admin_onedrive_level_must_agree_with_a_graph_reading_of_it(run):
    operation(run, "sharepoint_access", "sharePointSettings", [GRAPH_SPO])
    write(run, "normalized/sharepoint_tenant_settings.json", {"records": [{
        "read_state": "collected", "sharing_capability": "externalUserAndGuestSharing",
        "onedrive_sharing_capability": "existingExternalUserSharingOnly"}]})
    operation(run, "sharepoint_admin", "tenantSettings", [ADMIN_SPO], item_count=1)
    assert projection._spo(bundle(run)) == [SPO]
    operation(run, "sharepoint_admin", "tenantSettings", [{**ADMIN_SPO, "ODBSharingCapability": 0}], item_count=1)
    with pytest.raises(projection.Unavailable):
        projection._spo(bundle(run))


def test_sp_admin_read_must_be_one_row(run):
    graph_settings_only(run)
    operation(run, "sharepoint_admin", "tenantSettings", [ADMIN_SPO, ADMIN_SPO], item_count=2)
    with pytest.raises(projection.Unavailable):
        projection._spo(bundle(run))
    with pytest.raises(projection.Unavailable):
        aad._spo_rule(bundle(run))


def test_sp_admin_fields_replace_any_graph_spelling_of_them():
    raw = {"sharingCapability": "anyone", "oneDriveSharingCapability": "disabled", "defaultSharingLinkType": "view"}
    merged = projection.spo_with_admin(raw, {"ODBSharingCapability": 3, "DefaultSharingLinkType": 1})
    assert merged == {"sharingCapability": "anyone", "ODBSharingCapability": 3, "DefaultSharingLinkType": 1}
    assert projection.spo_with_admin(raw, {}) == raw


NEWER_UNSET = {"CoreDefaultShareLinkScope": -1, "OneDriveDefaultShareLinkScope": -1,
               "CoreDefaultShareLinkRole": 0, "OneDriveDefaultShareLinkRole": 0}
LINK_POLICIES = ("MS.SHAREPOINT.2.1v1", "MS.SHAREPOINT.2.2v1")


@pytest.mark.parametrize("newer,withheld", [
    ({}, ()),
    (NEWER_UNSET, ()),
    ({**NEWER_UNSET, "CoreDefaultShareLinkScope": 0}, ("MS.SHAREPOINT.2.1v1",)),
    ({**NEWER_UNSET, "OneDriveDefaultShareLinkScope": 1}, ("MS.SHAREPOINT.2.1v1",)),
    ({**NEWER_UNSET, "CoreDefaultShareLinkRole": 2}, ("MS.SHAREPOINT.2.2v1",)),
    ({**NEWER_UNSET, "OneDriveDefaultShareLinkRole": 4}, ("MS.SHAREPOINT.2.2v1",)),
    ({**NEWER_UNSET, "CoreDefaultShareLinkScope": None, "OneDriveDefaultShareLinkRole": "View"}, LINK_POLICIES),
], ids=["absent", "not_set", "core_anyone", "onedrive_organisation", "core_edit", "onedrive_restricted_view", "unusable"])
def test_sp_admin_read_carries_newer_link_settings_to_the_rules_only(run, newer, withheld):
    graph_settings_only(run)
    operation(run, "sharepoint_admin", "tenantSettings", [{**ADMIN_SPO, **newer}], item_count=1)
    result = projection.project_run(run)
    # The model evidence keeps its pinned shape; only the rule view holds the newer settings.
    assert result["SPO_tenant"] != NOT_COLLECTED and not set(result["SPO_tenant"][0]) & set(NEWER_UNSET)
    assert result.report["sections"]["SPO_tenant"]["status"] == "projected"
    assert "ignored_fields" not in result.report["sections"]["SPO_tenant"]
    assert result.rule_sections["SPO_tenant"] == [{**SPO, **newer}]
    assert aad._spo_rule(bundle(run)) == [{**SPO, **newer}]
    verdicts = spo_verdicts(run)
    for policy in LINK_POLICIES:
        assert verdicts[policy] == ("not_assessed" if policy in withheld else "met"), (policy, verdicts)


def test_sp_rule_variant_keeps_newer_link_settings(run):
    graph_settings_only(run)
    admin = {**ADMIN_SPO, "DefaultSharingLinkType": 3, "CoreDefaultShareLinkRole": 2}
    operation(run, "sharepoint_admin", "tenantSettings", [admin], item_count=1)
    result = projection.project_run(run)
    assert result.report["sections"]["SPO_tenant"]["rule_view"] == "variant"
    assert result.rule_sections["SPO_tenant"][0]["CoreDefaultShareLinkRole"] == 2
    verdicts = spo_verdicts(run)
    assert verdicts["MS.SHAREPOINT.2.1v1"] == "not_met" and verdicts["MS.SHAREPOINT.2.2v1"] == "not_assessed"


@pytest.mark.parametrize("newer,expected", [
    ({}, "met"), ({"CoreDefaultShareLinkScope": 0, "CoreDefaultShareLinkRole": 2}, "not_assessed")])
def test_sp_scubagear_export_judges_the_newer_link_settings_it_holds(tmp_path, newer, expected):
    from auditex.rule_assessment import assess_scubagear_export

    export = json.loads((ROOT / "tests/fixtures/scubagear-export/mocktenant-provider-export.json").read_text())
    export["SPO_tenant"][0].update(DefaultSharingLinkType=1, DefaultLinkPermission=1, **newer)
    write(tmp_path, "export.json", export)
    result = assess_scubagear_export(tmp_path / "export.json", tmp_path / "out", policies=list(LINK_POLICIES))
    assert [value_rule_verdict(row) for row in result["policies"]] == [expected, expected]


def app_default(exclude_actors="absent"):
    def entry(rtype, maxd=None):
        e = {"restrictionType": rtype, "state": "enabled", "restrictForAppsCreatedAfterDateTime": "0001-01-01T00:00:00Z",
             "maxLifetime": maxd}
        if exclude_actors != "absent":
            e["excludeActors"] = deepcopy(exclude_actors)
        return e
    scope = {"passwordCredentials": [entry("passwordAddition"), entry("passwordLifetime", "P90D")],
             "keyCredentials": [entry("asymmetricKeyLifetime", "P180D")]}
    return {"id": "default", "isEnabled": True, "applicationRestrictions": deepcopy(scope),
            "servicePrincipalRestrictions": deepcopy(scope)}


def app_answer(run, policy, exclude_actors):
    from azure_tenant_audit.value_rules import assess
    operation(run, "consent_policy", "defaultAppManagementPolicy", app_default(exclude_actors), singleton=True)
    sections = {"default_app_management_policy": projection.project_run(run).rule_sections["default_app_management_policy"],
                "app_management_policies": []}
    record = assess(policy, sections)
    return record["verdict"], record["cell"]


@pytest.mark.parametrize("blank", ["absent", None, {}, {"customSecurityAttributes": []}, {"customSecurityAttributes": None}])
def test_app_default_blank_actor_exemption_keeps_the_answer(run, blank):
    assert app_answer(run, "MS.AAD.5.5v1", blank) == ("met", "restrictions_compliant")
    assert app_answer(run, "MS.AAD.5.6v1", blank) == ("not_applicable", "moot_addition_blocked")


@pytest.mark.parametrize("policy", ["MS.AAD.5.5v1", "MS.AAD.5.6v1", "MS.AAD.5.7v1"])
@pytest.mark.parametrize("enabled, answer", [
    (False, ("not_met", "restriction_not_met")), (None, ("not_assessed", "restriction_unusable")),
    ("true", ("not_assessed", "restriction_unusable")), ("absent", ("not_assessed", "restriction_unusable"))])
def test_the_restrictions_of_a_default_policy_that_is_not_shown_to_be_on_never_pass(run, policy, enabled, answer):
    from azure_tenant_audit.value_rules import assess
    raw = {**app_default(), "isEnabled": enabled}
    if enabled == "absent":
        del raw["isEnabled"]
    operation(run, "consent_policy", "defaultAppManagementPolicy", raw, singleton=True)
    view = projection.project_run(run).rule_sections["default_app_management_policy"]
    record = assess(policy, {"default_app_management_policy": view, "app_management_policies": []})
    assert (record["verdict"], record["cell"]) == answer


@pytest.mark.parametrize("policy", ["MS.AAD.5.5v1", "MS.AAD.5.6v1", "MS.AAD.5.7v1"])
def test_app_default_actor_exemption_is_never_every_app(run, policy):
    """Review R042: an excludeActors exemption lets the actors it names still add credentials, so the rule view may not
    show the restriction as unqualified. ScubaGear's Rego does not read the field; the section is withheld (not assessed)."""
    exempt = {"customSecurityAttributes": [{"id": "synthetic-attribute", "operator": "equals", "value": True}]}
    assert app_answer(run, policy, exempt) == ("not_assessed", "section_not_collected")


def test_app_actor_exemption_on_a_disabled_entry_or_policy_does_not_withhold(run):
    """Impact prediction 2: an exemption on an entry that is not enforced, or on a disabled custom policy, cannot widen a pass."""
    from azure_tenant_audit.value_rules import assess
    exempt = {"customSecurityAttributes": [{"id": "synthetic-attribute", "operator": "equals", "value": True}]}
    raw = app_default()
    raw["applicationRestrictions"]["passwordCredentials"][0].update(state="disabled", excludeActors=exempt)
    operation(run, "consent_policy", "defaultAppManagementPolicy", raw, singleton=True)
    view = projection.project_run(run).rule_sections["default_app_management_policy"]
    record = assess("MS.AAD.5.5v1", {"default_app_management_policy": view, "app_management_policies": []})
    assert (record["verdict"], record["cell"]) == ("not_met", "restriction_not_met")
    operation(run, "consent_policy", "defaultAppManagementPolicy", app_default(), singleton=True)
    custom = {"id": "synthetic-custom", "isEnabled": False, "restrictions": {"passwordCredentials": [
        {"restrictionType": "passwordAddition", "state": "enabled", "restrictForAppsCreatedAfterDateTime": "0001-01-01T00:00:00Z",
         "maxLifetime": None, "excludeActors": exempt}]}}
    operation(run, "consent_policy", "appManagementPolicies", [custom])
    operation(run, "consent_policy", "appManagementPolicyAppliesTo",
              [{"policyId": "synthetic-custom", "appliesTo": [{"id": "synthetic-app"}], "appliesToTruncated": False}])
    sections = projection.project_run(run).rule_sections
    record = assess("MS.AAD.5.5v1", {k: sections[k] for k in ("default_app_management_policy", "app_management_policies")})
    assert (record["verdict"], record["cell"]) == ("met", "restrictions_compliant")


@pytest.mark.parametrize("disabled_extra", [{"conditions": {"futureCondition": ["mock"]}}, {"grantControls": {"termsOfUse": "not-a-list"}}])
def test_ca_disabled_policy_cannot_withhold_the_rule_view(run, disabled_extra):
    """Impact prediction 3: a disabled policy cannot change a verdict, so its unreadable extras never withhold the rule view."""
    from azure_tenant_audit.value_rules import assess
    manifest = json.loads((run / "run-manifest.json").read_text())
    write(run, "run-manifest.json", {**manifest, "rule_parameters": {"break_glass_accounts": []}})
    enabled = deepcopy(CA)
    enabled["conditions"]["users"].update(excludeRoles=[], excludeGuestsOrExternalUsers=None)
    enabled["grantControls"] = {"builtInControls": ["mfa"], "operator": "AND", "authenticationStrength": None, "termsOfUse": ["mock"]}
    disabled = deepcopy(enabled)
    disabled["state"] = "disabled"
    for key, value in disabled_extra.items():
        disabled[key].update(value)
    operation(run, "conditional_access", "conditionalAccessPolicies", [enabled, disabled])
    view = projection.project_run(run).rule_sections["conditional_access_policies"]
    assert isinstance(view, list)
    record = assess("MS.AAD.3.2v2", {"conditional_access_policies": view, "scuba_config": {"Aad": None, "CapExclusions": {}, "RoleExclusions": {}}})
    assert (record["verdict"], record["cell"]) == ("met", "met_policy_clean")
