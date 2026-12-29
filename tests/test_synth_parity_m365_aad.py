"""The M365 AAD parity sections: determinism, boundary reach, and lane B (our sample path against our export path).

Lane B writes one model two ways, replays the Graph-shaped sample through ``auditex run --offline`` and reads the
ScubaGear-shaped export, then compares the value-rule answer of every MS.AAD policy. A difference is explained only
when a section the policy reads was withheld on one side or the sample view could not write it; any other difference
is a harness or projection bug and fails the test.
"""
from __future__ import annotations

import copy
import importlib
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
importlib.import_module("synth-tenants")
from synth_tenants.parity import m365_aad as aad  # noqa: E402
from synth_tenants.parity import model, pools  # noqa: E402
from synth_tenants.spec import parse_parity_spec  # noqa: E402

SPEC = json.loads((ROOT / "scripts/synth_tenants/specs/parity-small.json").read_text(encoding="utf-8"))["specs"][0]
TENANT = "11111111-1111-4111-8111-111111111111"


def _withheld(value) -> bool:
    return isinstance(value, dict) and value.get("collection_status") == "not_collected"


@pytest.fixture(scope="module")
def m365_pools() -> pools.Pools:
    return pools.load_pools("m365")


def _spec(**changes):
    return parse_parity_spec({**SPEC, **changes})


def _build(spec, index, m365_pools):
    model.load_builders()
    return model.build_model(spec, index, m365_pools)


def _answer(row: dict) -> tuple:
    precheck = row.get("rule_precheck") or {}
    met = next((c.get("value") for c in row.get("claims", []) if c.get("id") == "requirement_met"), None)
    return precheck.get("cell"), precheck.get("reason_code"), met


def _lane_b(tmp_path: Path, sections: dict) -> tuple[dict, dict, set[str], dict]:
    """Per policy answers of both paths, the sections explaining a difference, and the replayed run's validation."""
    from auditex import rule_assessment, scuba_projection, scubagear_export
    from azure_tenant_audit import cli
    from azure_tenant_audit.scuba_assessment import policy_catalogue

    catalogue = policy_catalogue()["policies"]
    policies = sorted(p for p in catalogue if p.startswith("MS.AAD"))
    sample = json.loads((ROOT / "examples/demo_tenant/demo_tenant.json").read_text(encoding="utf-8"))
    for collector, operations in aad.sample_fragment(sections).items():
        sample.setdefault(collector, {}).update(copy.deepcopy(operations))
    export = {**aad.export_fragment(sections), "scuba_config": {"M365Environment": "commercial"},
              "tenant_id": TENANT, "tenant_details": {"TenantId": TENANT}}
    (tmp_path / "sample.json").write_text(json.dumps(sample), encoding="utf-8")
    (tmp_path / "export.json").write_text(json.dumps(export), encoding="utf-8")
    assert cli.main(["--offline", "--as-of", SPEC["as_of"], "--sample", str(tmp_path / "sample.json"),
                     "--tenant-name", "t", "--run-name", "r", "--out", str(tmp_path / "runs")]) in (0, 1)
    run = tmp_path / "runs" / "t-r"
    ours = {r["policy_id"]: _answer(r) for r in rule_assessment.assess_run(run, policies=policies)["policies"]}
    theirs = {r["policy_id"]: _answer(r) for r in rule_assessment.assess_scubagear_export(
        tmp_path / "export.json", tmp_path / "out", policies=policies)["policies"]}
    sample_side = scuba_projection.project_run(run).rule_sections
    export_side, _ = scubagear_export.project_export(scubagear_export.load_export(tmp_path / "export.json"), catalogue)
    explaining = set(aad.view_gaps(sections))
    for name in aad.SECTIONS:
        if _withheld(sample_side.get(name)) != _withheld(export_side.rule_sections.get(name)):
            explaining.add(name)
    reads = {p: set(catalogue[p]["sections"]) for p in policies}
    unexplained = {p: (ours[p], theirs[p]) for p in policies if ours[p] != theirs[p] and not reads[p] & explaining}
    validation = json.loads((run / "validation.json").read_text(encoding="utf-8"))
    projected = {n for n, row in export_side.report["sections"].items() if row["status"] == "projected"}
    return ours, theirs, explaining, {"unexplained": unexplained, "valid": validation["valid"], "projected": projected}


def test_models_are_byte_identical_and_cover_every_aad_section(m365_pools) -> None:
    spec = _spec()
    first = [_build(spec, i, m365_pools).line() for i in range(12)]
    assert first == [_build(spec, i, m365_pools).line() for i in range(12)]
    assert len(set(first)) == 12
    for line in first:
        assert set(aad.SECTIONS) <= set(json.loads(line)["sections"])


def test_the_boundary_mutators_and_pools_reach_the_aad_sections(m365_pools) -> None:
    spec = _spec(count=200)
    seen = set()
    origins = set()
    for i in range(200):
        for draw in _build(spec, i, m365_pools).draws:
            origins.add(draw["origin"])
            if draw["origin"] == "boundary" and draw["section"] in aad.SECTIONS:
                seen.add(draw["mutator"])
    assert origins == {"pool", "boundary"}
    assert len(seen) >= 6, seen


def test_clean_tenants_draw_no_boundary_values(m365_pools) -> None:
    spec = _spec()
    clean = [i for i in range(spec.count) if spec.is_clean(i)]
    assert clean and all(
        d["origin"] == "pool" for i in clean[:10] for d in _build(spec, i, m365_pools).draws)


def test_default_tenants_agree_on_all_31_policies_and_are_decided(tmp_path: Path, m365_pools) -> None:
    spec = _spec(mix={"pool": 0.0, "default": 1.0, "boundary": 0.0})
    cells = set()
    for index in range(3):
        sections = _build(spec, index, m365_pools).sections
        assert aad.view_gaps(sections) == []
        directory = tmp_path / str(index)
        directory.mkdir()
        ours, theirs, _, result = _lane_b(directory, sections)
        assert result["valid"] is True
        assert {"authorization_policies", "privileged_users", "service_plans"} <= result["projected"]  # pack shape digests
        assert len(ours) == 31 and ours == theirs
        cells |= {answer[0] for answer in ours.values()}
    assert {"met_policy_clean", "no_policy_meets", "all_clear", "role_flagged"} <= cells


def test_clean_small_spec_tenants_replay_and_every_difference_is_explained(tmp_path: Path, m365_pools) -> None:
    spec = _spec()
    clean = [i for i in range(spec.count) if spec.is_clean(i)][:3]
    for index in clean:
        directory = tmp_path / str(index)
        directory.mkdir()
        _, _, _, result = _lane_b(directory, _build(spec, index, m365_pools).sections)
        assert result["valid"] is True
        assert result["unexplained"] == {}, (index, result["unexplained"])


def test_ordinary_inputs_define_the_eight_roles_under_consistent_ids() -> None:
    from scuba_parity import sweep

    from azure_tenant_audit.identity_controls import SCUBA_PRIVILEGED_ROLES

    # The 24 tenants of the reference archive's spec, built as every new sweep builds them.
    spec = parse_parity_spec({"family": "parity", "seed": 207391, "provider": "m365", "count": 24, "as_of": "2026-12-15",
                              "users": [10, 20], "mix": {"pool": 0.4, "default": 0.4, "boundary": 0.2}, "clean_every": 5})
    render, vectors = sweep.module_renderer("m365"), pools.load_pools("m365")
    eight = {name: role_id for role_id, name in SCUBA_PRIVILEGED_ROLES.items()}
    replayed = 0
    for index in range(spec.count):
        tenant = model.build_model(spec, index, vectors)
        view = render(tenant)
        assert {row["DisplayName"]: row["RoleTemplateId"] for row in view.export["privileged_roles"]} == eight, index
        if "privileged_users" in tenant.focus:  # its user map takes boundary draws: roles and names of any kind
            continue
        users = view.export["privileged_users"]
        held = {(user["id"], eight[role]) for user in users.values() for role in user["roles"]}
        assert held == {(a["PrincipalId"], row["RoleTemplateId"]) for row in view.export["privileged_roles"]
                        for a in row["Assignments"]}, index
        if "privileged_roles" in view.export_only:
            continue
        replayed += 1
        identity, governance = view.sample["identity"], view.sample["identity_governance"]
        assert {row["displayName"]: row["id"] for row in identity["roleDefinitions"]["value"]} == eight, index
        assert {(row["principalId"], row["roleDefinitionId"]) for row in identity["roleAssignments"]["value"]} == held
        assert {row["roleDefinitionId"] for row in governance["roleManagementPolicyAssignments"]["value"]} == set(eight.values())
        assert {(row["principalId"], row["roleDefinitionId"])
                for row in governance["roleAssignmentScheduleInstances"]["value"]} == held
    assert replayed >= 20


def test_default_administrator_policies_name_the_ids_of_the_role_rows(m365_pools) -> None:
    spec = _spec(mix={"pool": 0.0, "default": 1.0, "boundary": 0.0})
    named = set()
    for index in range(20):
        sections = _build(spec, index, m365_pools).sections
        ids = {row["DisplayName"]: row["RoleTemplateId"] for row in sections["privileged_roles"]}
        included = {role for policy in sections["conditional_access_policies"]
                    for role in policy["Conditions"]["Users"]["IncludeRoles"]}
        assert included == {ids[role] for user in sections["privileged_users"].values() for role in user["roles"]}, index
        named |= included
    assert named == set(aad.BASELINE_ROLE_IDS.values())


def test_clean_sections_hold_only_graph_role_rules_users_and_guest_roles() -> None:
    from synth_tenants.parity import m365_aad as aad
    from synth_tenants.parity import model as pmodel
    from synth_tenants.parity.pools import load_pools
    from synth_tenants.spec import parse_parity_spec
    spec = parse_parity_spec({"family": "parity", "seed": 9, "provider": "m365", "count": 30, "as_of": "2026-11-25",
                              "mix": {"pool": 0.5, "default": 0.5, "boundary": 0.0}})
    pools = load_pools("m365")
    full = 0
    for index in range(spec.count):
        sections = pmodel.build_model(spec, index, pools).sections
        for row in sections["privileged_roles"]:
            ids = [rule["Id"] for rule in row["Rules"]]
            assert set(ids) <= aad.GRAPH_RULE_IDS and len(ids) == len(set(ids))
            full += any(i.startswith("Enablement_") for i in ids)
        for user in sections["privileged_users"].values():
            assert isinstance(user["DisplayName"], str) and "OnPremisesImmutableId" in user
        assert sections["authorization_policies"][0]["GuestUserRoleId"] in aad.GUEST_ROLES or any(
            d["path"].endswith("GuestUserRoleId") for d in pmodel.build_model(spec, index, pools).draws)
    assert full  # some tenants carry the whole rule set ScubaGear exports


# A value Graph cannot return is written by nobody: the sample view leaves its section out and names it, so lane B treats
# the section as one only the export carries.
def _graph_impossible():
    def ca(change):
        def apply(sections):
            change(sections["conditional_access_policies"][0])
        return apply

    def first(section, change):
        def apply(sections):
            change(sections[section][0])
        return apply

    def set_key(key, value):
        return lambda row: row.__setitem__(key, value)

    yield "conditional_access_policies", "guest exclusion as text", ca(
        lambda row: row["Conditions"]["Users"].__setitem__("ExcludeGuestsOrExternalUsers", "b2bCollaborationGuest"))
    yield "conditional_access_policies", "strength not an object", ca(
        lambda row: row["GrantControls"].__setitem__("AuthenticationStrength", "mfa"))
    yield "conditional_access_policies", "unknown state", ca(set_key("State", "on"))
    yield "service_plans", "P2 name under the P1 id", lambda s: s["service_plans"].__setitem__(
        0, {"ServicePlanId": "c7d91867-e1ce-4402-8d4f-22188b44b6c2", "ServicePlanName": "AAD_PREMIUM_P2"})
    yield "service_plans", "one id under two names", lambda s: s["service_plans"].append(
        {**s["service_plans"][0], "ServicePlanName": "OTHER_PLAN"})
    yield "service_plans", "null plan name", lambda s: s["service_plans"].append(
        {"ServicePlanId": "11111111-2222-4333-8444-555555555555", "ServicePlanName": None})
    yield "authentication_method", "migration state not text", first(
        "authentication_method", lambda row: row["authentication_method_policy"].__setitem__("PolicyMigrationState", 3))
    yield "authorization_policies", "invites outside the enumeration", first(
        "authorization_policies", set_key("AllowInvitesFrom", "anyone"))
    yield "directory_settings", "no display name", first("directory_settings", lambda row: row.pop("DisplayName"))
    yield "privileged_roles", "a rule without its source", first(
        "privileged_roles", lambda row: row["Rules"][0].pop("RuleSource"))
    yield "privileged_roles", "another role's rule source", first(
        "privileged_roles", lambda row: row["Rules"][0].__setitem__("RuleSource", "Someone Else"))
    yield "default_app_management_policy", "a lifetime that is no duration", first(
        "default_app_management_policy",
        lambda row: row["ApplicationRestrictions"]["KeyCredentials"][0].__setitem__("MaxLifetime", "P-5D"))
    yield "risky_delegated_permission_classifications", "an empty classification row", lambda s: s[
        "risky_delegated_permission_classifications"].append({"AppId": "00000003-0000-0000-c000-000000000000",
                                                              "DisplayName": "Microsoft Graph", "ObjectId": "o",
                                                              "RiskyPermClassifications": []})


@pytest.mark.parametrize(("section", "label", "change"), list(_graph_impossible()),
                         ids=[f"{s}-{label}" for s, label, _ in _graph_impossible()])
def test_a_value_graph_cannot_return_is_export_only(section, label, change, m365_pools) -> None:
    spec = _spec(mix={"pool": 0.0, "default": 1.0, "boundary": 0.0})
    for index in range(6):
        sections = copy.deepcopy(_build(spec, index, m365_pools).sections)
        if section not in sections or not sections[section]:
            continue
        assert aad.view_gaps(sections) == []
        try:
            change(sections)
        except (KeyError, IndexError):  # this tenant has no row to change
            continue
        assert aad.view_gaps(sections) == [section], (index, label)
        assert section in aad.export_only(sections)
        return
    pytest.fail(f"no default tenant held a row for {label}")


def test_a_custom_app_policy_entry_must_carry_the_policy_level_applies_to() -> None:
    target = [{"Id": "22222222-2222-4222-8222-222222222222"}]
    entry = {"AppliesTo": copy.deepcopy(target), "MaxLifetime": None, "RestrictForAppsCreatedAfterDateTime": None,
             "RestrictionType": "trustedCertificateAuthority", "State": "enabled"}
    row = {"AppliesTo": target, "DisplayName": "Custom", "Id": "33333333-3333-4333-8333-333333333333", "IsEnabled": True,
           "Restrictions": {"KeyCredentials": [entry], "PasswordCredentials": []}}
    assert aad.view_gaps({"app_management_policies": [row]}) == []
    other = copy.deepcopy(row)
    other["Restrictions"]["KeyCredentials"][0]["AppliesTo"] = [{"Id": "44444444-4444-4444-8444-444444444444"}]
    assert aad.view_gaps({"app_management_policies": [other]}) == ["app_management_policies"]


def test_clean_tenants_hold_only_values_graph_returns(m365_pools) -> None:
    spec = _spec()
    clean = [i for i in range(spec.count) if spec.is_clean(i)][:12]
    assert clean
    for index in clean:
        assert aad.view_gaps(_build(spec, index, m365_pools).sections) == [], index


def test_the_administrator_reads_stand_when_the_role_rules_cannot_be_written() -> None:
    admin = {"id": "55555555-5555-4555-8555-555555555555", "DisplayName": "Ada Brennan", "OnPremisesImmutableId": None,
             "roles": ["Global Administrator"]}
    sections = {"privileged_users": {admin["id"]: admin}, "privileged_roles": [{"DisplayName": "Global Administrator",
                "RoleTemplateId": aad.ROLE_IDS["Global Administrator"], "Assignments": [], "Rules": [{"Id": "Other_Rule"}]}]}
    fragment, gaps = aad.render_sample(sections)
    assert gaps == ["privileged_roles"]
    assert set(fragment["identity_governance"]) == {"roleAssignmentSchedules", "roleEligibilitySchedules"}


def test_a_rule_holding_another_kinds_field_is_no_graph_rule() -> None:
    # F1 lane B: the exporter never writes a Setting on a notification rule; the export withholds the roles for it.
    rule = {"Id": "Notification_Admin_Admin_Eligibility", "NotificationRecipients": [], "NotificationType": "Email",
            "RuleSource": "User Administrator", "RuleSourceType": "Directory Role"}
    assert aad._graph_rule(rule)
    assert not aad._graph_rule({**rule, "Setting": None})
    assert not aad._graph_rule({**rule, "MaximumDuration": "P1D"})
    approval = {"Id": "Approval_EndUser_Assignment", "Setting": {"IsApprovalRequired": True},
                "RuleSource": "User Administrator", "RuleSourceType": "Directory Role"}
    assert aad._graph_rule(approval) and not aad._graph_rule({**approval, "EnabledRules": []})


def test_reads_graph_never_returns_empty_or_null_are_export_only() -> None:
    # F1 lane B: the export reads [] as an empty section and a null grant list as a value; the replay withholds both.
    assert set(aad.view_gaps({"authorization_policies": [], "privileged_roles": []})) >= {
        "authorization_policies", "privileged_roles"}
    row = {"Id": "authorizationPolicy", "GuestUserRoleId": aad.GUEST_ROLES[0], "AllowInvitesFrom": "everyone",
           "DefaultUserRolePermissions": {"AllowedToCreateApps": False},
           "PermissionGrantPolicyIdsAssignedToDefaultUserRole": []}
    assert "authorization_policies" not in aad.view_gaps({"authorization_policies": [row]})
    row["PermissionGrantPolicyIdsAssignedToDefaultUserRole"] = None
    assert "authorization_policies" in aad.view_gaps({"authorization_policies": [row]})
