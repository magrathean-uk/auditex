"""Identity controls that read pass on an answer that does not show it, each through a live run over a fake Graph."""
from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from graph_fakes import NOW, FakeGraph, load, run_collectors

GLOBAL_ADMIN = "62e90394-69f5-4237-9190-012177145e10"


def _graph(**objects: Any) -> FakeGraph:
    permissions = {"allowedToCreateApps": False, "permissionGrantPoliciesAssigned": []}
    return FakeGraph(
        lists={"/policies/permissionGrantPolicies": [{"id": "microsoft-user-default-low", "displayName": "Low"}], "beta:/settings": []},
        objects={
            "/policies/adminConsentRequestPolicy": {"id": "adminConsentRequestPolicy", "isEnabled": True},
            "/policies/authorizationPolicy": {"id": "authorizationPolicy", "defaultUserRolePermissions": permissions},
            "/policies/defaultAppManagementPolicy": {"id": "00000000-0000-0000-0000-000000000000", "isEnabled": True,
                                                     **{f"{kind}Restrictions": {"passwordCredentials": [], "keyCredentials": []}
                                                        for kind in ("application", "servicePrincipal")}},
            "/policies/identitySecurityDefaultsEnforcementPolicy": {"id": "00000000-0000-0000-0000-000000000005", "isEnabled": False},
            **objects,
        },
    )


def _run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fake: FakeGraph, collectors: str) -> tuple[dict[str, tuple[str, set]], list[dict]]:
    """``framework control -> (status, reasons of its rules)`` and the findings."""
    _, run_dir = run_collectors(monkeypatch, tmp_path, fake, collectors)
    pack = load(run_dir, "reports/report-pack.json")
    alignment = pack.get("baseline_alignment") or pack["summary"]["baseline_alignment"]
    controls = {
        row["control_id"]: (row["status"], {rule.get("reason") for rule in row["rule_statuses"]} - {None})
        for name in ("cis_m365_v7", "cisa_scuba") for row in alignment["frameworks"][name]["controls"]
    }
    return controls, load(run_dir, "findings/findings.json") or []


# ---- User consent: Microsoft's own examples write the grants with a lower-case m ---------------------------------

SELF = "managePermissionGrantsForSelf."


@pytest.mark.parametrize(("assigned", "status", "rule"), [
    ([SELF + "microsoft-user-default-legacy"], "fail", "consent_policy.user_consent_unrestricted"),
    (["MANAGEPERMISSIONGRANTSFORSELF.Microsoft-User-Default-Legacy"], "fail", "consent_policy.user_consent_unrestricted"),
    # Microsoft's PowerShell example gives the prefix twice.
    ([SELF + SELF + "microsoft-user-default-legacy"], "fail", "consent_policy.user_consent_unrestricted"),
    ([SELF + "microsoft-user-default-low"], "fail", "consent_policy.user_consent_limited"),
    ([SELF + "contoso-consent"], "not_assessed", "consent_policy.user_consent_unverified"),
    (["contoso-consent"], "not_assessed", "consent_policy.user_consent_unverified"),
    # A known grant already shows that users can consent, whatever the other assignment allows.
    ([SELF + "microsoft-user-default-low", "contoso-consent"], "fail", "consent_policy.user_consent_limited"),
    ([SELF + "microsoft-user-default-low", SELF + "contoso-consent"], "fail", "consent_policy.user_consent_limited"),
    ([SELF + "microsoft-user-default-low", SELF + "microsoft-user-default-future"], "fail", "consent_policy.user_consent_limited"),
    (["managePermissionGrantsForOwnedResource.microsoft-dynamically-managed-permissions-for-team"], "pass", None),
    ([], "pass", None),
])
def test_a_consent_grant_counts_however_it_is_spelled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, assigned: list[str], status: str, rule: str | None,
) -> None:
    fake = _graph(**{"/policies/authorizationPolicy": {
        "id": "authorizationPolicy", "defaultUserRolePermissions": {"permissionGrantPoliciesAssigned": assigned}}})
    controls, findings = _run(tmp_path, monkeypatch, fake, "consent_policy")

    assert controls["5.1.5.1"][0] == controls["MS.AAD.5.2v1"][0] == status
    assert [row["rule_id"] for row in findings if "user_consent" in row["rule_id"]] == ([rule] if rule else [])


# ---- The admin consent workflow: an answer without the switch is no answer ---------------------------------------


@pytest.mark.parametrize("answer", [
    {"id": "adminConsentRequestPolicy", "isEnabled": None}, {"id": "adminConsentRequestPolicy", "notifyReviewers": False}, {},
    {"value": []}, {"id": "adminConsentRequestPolicy", "isEnabled": "false"},
])
def test_an_admin_consent_policy_without_its_switch_is_not_assessed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, answer: dict) -> None:
    controls, _ = _run(tmp_path, monkeypatch, _graph(**{"/policies/adminConsentRequestPolicy": answer}), "consent_policy")

    for control in ("5.1.5.2", "MS.AAD.5.3v1"):
        assert controls[control] == ("not_assessed", {"admin_consent_setting_not_read"}), control


@pytest.mark.parametrize(("enabled", "status"), [(True, "pass"), (False, "fail")])
def test_a_read_admin_consent_switch_decides(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, enabled: bool, status: str) -> None:
    fake = _graph(**{"/policies/adminConsentRequestPolicy": {"id": "adminConsentRequestPolicy", "isEnabled": enabled}})
    controls, _ = _run(tmp_path, monkeypatch, fake, "consent_policy")

    assert controls["5.1.5.2"][0] == controls["MS.AAD.5.3v1"][0] == status


# ---- MFA: registered with a method that the policy does not allow ------------------------------------------------


def _person(number: int) -> dict[str, Any]:
    return {"id": f"0000000{number}-0000-4000-8000-000000000001", "displayName": f"User {number}", "userType": "Member", "accountEnabled": True,
            "userPrincipalName": f"user{number}@contoso.example", "createdDateTime": "2024-01-01T00:00:00Z", "lastPasswordChangeDateTime": NOW,
            "signInActivity": {"lastSignInDateTime": NOW, "lastSuccessfulSignInDateTime": NOW}}


def _tenant(people: int, *, admins: int, group: dict[str, Any] | None = None) -> FakeGraph:
    fake = _graph()
    users = [_person(number) for number in range(1, people + 1)]
    assignments = [{"id": f"ra-{row['id'][:8]}", "roleDefinitionId": GLOBAL_ADMIN, "principalId": row["id"], "directoryScopeId": "/",
                    "principal": {"@odata.type": "#microsoft.graph.user", "id": row["id"]}} for row in users[:admins]]
    if group:
        assignments.append({"id": "ra-group", "roleDefinitionId": GLOBAL_ADMIN, "principalId": group["id"], "directoryScopeId": "/",
                            "principal": {"@odata.type": "#microsoft.graph.group", **group}})
    schedule = {"roleDefinitionId": GLOBAL_ADMIN, "directoryScopeId": "/", "assignmentType": "Assigned", "memberType": "Direct"}
    role = {"id": GLOBAL_ADMIN, "displayName": "Global Administrator", "templateId": GLOBAL_ADMIN, "isBuiltIn": True}
    fake.lists.update({
        "/users": users, "/organization": [{"id": "t-1", "displayName": "Contoso", "verifiedDomains": []}],
        "/domains": [{"id": "contoso.example", "isVerified": True, "isDefault": True, "authenticationType": "Managed"}],
        "/roleManagement/directory/roleDefinitions": [role], "/roleManagement/directory/roleAssignments": assignments,
        "/roleManagement/directory/roleAssignmentSchedules": [
            {"id": f"{row['id']}-s", "principalId": row["principalId"], **schedule, "status": "Provisioned",
             "scheduleInfo": {"startDateTime": "2025-01-01T00:00:00Z", "expiration": {"type": "noExpiration", "endDateTime": None}}}
            for row in assignments],
        "/roleManagement/directory/roleAssignmentScheduleInstances": [
            {"id": f"{row['id']}-i", "principalId": row["principalId"], **schedule, "startDateTime": "2025-01-01T00:00:00Z", "endDateTime": None}
            for row in assignments],
        "/subscribedSkus": [{"id": "s", "skuId": "s1", "skuPartNumber": "AAD_PREMIUM_P2", "capabilityStatus": "Enabled", "servicePlans": [
            {"servicePlanId": "eec0eb4f-6444-4f95-aba0-50c24d67f998", "servicePlanName": "AAD_PREMIUM_P2", "provisioningStatus": "Success"}]}],
    })
    return fake


def _registered(fake: FakeGraph, *capable: Any) -> FakeGraph:
    rows = []
    for user, value in zip(fake.lists["/users"], capable, strict=True):
        row = {"id": user["id"], "userPrincipalName": user["userPrincipalName"], "userType": "member", "isAdmin": False, "isMfaRegistered": True,
               "isMfaCapable": value, "methodsRegistered": ["mobilePhone"]}
        rows.append({key: item for key, item in row.items() if item != "absent"})
    fake.lists["/reports/authenticationMethods/userRegistrationDetails"] = rows
    return fake


def test_an_account_whose_method_the_policy_does_not_allow_is_not_mfa_capable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """``isMfaRegistered`` counts a method that "may not necessarily be allowed by the authentication methods policy";
    ``isMfaCapable`` does not. CIS 5.2.3.4 asks for capable users."""
    fake = _registered(_tenant(4, admins=2), False, True, False, True)
    controls, findings = _run(tmp_path, monkeypatch, fake, "identity,auth_methods,identity_governance,licensing,conditional_access")
    raised = {row["rule_id"]: row for row in findings if "mfa_not_registered" in row["rule_id"]}

    assert controls["5.2.3.4"][0] == "fail"
    assert set(raised) == {"identity.global_admin_mfa_not_registered", "identity.user_mfa_not_registered"}
    for row in raised.values():
        assert "not allow" in row["description"] and "not registered" not in row["title"]
        assert row["returned_value"]["is_mfa_registered"] is True and row["returned_value"]["is_mfa_capable"] is False


@pytest.mark.parametrize(("capable", "status", "reason"), [
    ((True, True, True), "pass", set()),
    ((True, True, None), "not_assessed", {"registration_report_incomplete:1"}),
    ((True, True, "absent"), "not_assessed", {"registration_report_incomplete:1"}),
    # A run folder of an earlier version, or a sample, whose report never had the field is judged on registration.
    (("absent", "absent", "absent"), "pass", set()),
])
def test_a_missing_mfa_capability_is_no_pass(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capable: tuple, status: str, reason: set[str],
) -> None:
    controls, _ = _run(tmp_path, monkeypatch, _registered(_tenant(3, admins=1), *capable), "identity,auth_methods,identity_governance,licensing,conditional_access")

    assert controls["5.2.3.4"][0] == status
    assert reason <= controls["5.2.3.4"][1]


# ---- Global Administrators through a group: its eligible members are not read ------------------------------------


@pytest.mark.parametrize("members", [0, 1])
def test_a_group_that_holds_global_administrator_leaves_the_upper_bound_open(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, members: int) -> None:
    group = {"id": "99999999-0000-4000-8000-000000000009", "displayName": "Role group"}
    fake = _tenant(4, admins=2, group=group)
    rows = [{"@odata.type": "#microsoft.graph.user", **row} for row in fake.lists["/users"][2:2 + members]]
    fake.lists.update({"/groups": [{**group, "isAssignableToRole": True, "securityEnabled": True, "groupTypes": []}],
                       f"/groups/{group['id']}/members": rows, f"/groups/{group['id']}/transitiveMembers": rows,
                       f"/groups/{group['id']}/owners": []})
    controls, _ = _run(tmp_path, monkeypatch, fake, "identity,identity_governance,licensing,directory_relationships")

    for control in ("1.1.3", "MS.AAD.7.1v1"):
        assert controls[control][0] == "not_assessed", control
        assert "admin_set_unknown:group_eligible_members_not_collected" in controls[control][1]


def test_global_administrators_without_a_group_are_counted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    controls, _ = _run(tmp_path, monkeypatch, _tenant(4, admins=3), "identity,identity_governance,licensing,directory_relationships")

    assert controls["1.1.3"][0] == controls["MS.AAD.7.1v1"][0] == "pass"


# ---- An app secret without a start date --------------------------------------------------------------------------


@pytest.mark.parametrize("start", [None, "2026-01-01T00:00:00Z", "2026-01-01T00:00:00"])
@pytest.mark.parametrize(("end", "raised"), [
    ("2099-12-31T00:00:00Z", True), ("2099-12-31T00:00:00", True), ("2020-01-01T00:00:00Z", False), ("2020-01-01T00:00:00", False),
])
def test_a_secret_without_a_start_date_is_measured_from_now(start: str | None, end: str, raised: bool) -> None:
    from azure_tenant_audit.findings import _first_long_validity_secret

    found = _first_long_validity_secret([{"key_id": "k1", "start_date_time": start, "end_date_time": end}])
    assert (found is not None) is raised
    if found:
        assert found["validity_days"] > 730 and found["start_date_time"] == start
