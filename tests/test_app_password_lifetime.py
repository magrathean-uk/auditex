"""CIS 5.1.5.4 asks for a cap on the lifetime of application passwords. It passed whenever no long-lived secret existed,
whatever the app management policies said. Every case runs a live collection over a fake Graph and asks ``assess`` too."""
from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from graph_fakes import FakeGraph, load, run_collectors

from auditex.scuba_projection import project_run
from azure_tenant_audit.app_password_lifetime import app_lifetime_cap
from azure_tenant_audit.value_rules import assess

RULE = "consent_policy.app_password_lifetime_not_capped"
ALL_APPS = "0001-01-01T00:00:00Z"


def _entry(kind: str = "passwordLifetime", days: str | None = "P180D", state: Any = "enabled", after: Any = ALL_APPS, **fields: Any) -> dict[str, Any]:
    return {"restrictionType": kind, "state": state, "restrictForAppsCreatedAfterDateTime": after,
            "maxLifetime": days if kind == "passwordLifetime" else None, **fields}


def _policy(apps: Any = (), principals: Any = None, enabled: Any = True) -> dict[str, Any]:
    principals = apps if principals is None else principals
    return {"id": "00000000-0000-0000-0000-000000000000", "displayName": "Default app management tenant policy", "isEnabled": enabled,
            **{f"{name}Restrictions": {"passwordCredentials": list(rows), "keyCredentials": []} if isinstance(rows, (list, tuple)) else rows
               for name, rows in (("application", apps), ("servicePrincipal", principals)) if rows != "absent"}}


def _custom(*rows: dict[str, Any], enabled: Any = True) -> dict[str, Any]:
    return {"id": "custom-1", "displayName": "Custom", "isEnabled": enabled, "restrictions": {"passwordCredentials": list(rows), "keyCredentials": []}}


def _run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, default: Any, custom: Any = None, targets: Any = (), old_secret: bool = False) -> Path:
    base, errors = "/policies/appManagementPolicies", {}
    refused = (403, "Forbidden")
    objects = {
        "/policies/adminConsentRequestPolicy": {"id": "adminConsentRequestPolicy", "isEnabled": True},
        "/policies/authorizationPolicy": {"id": "authorizationPolicy", "defaultUserRolePermissions": {
            "allowedToCreateApps": False, "permissionGrantPoliciesAssigned": []}},
    }
    if default == "refused":
        errors["/policies/defaultAppManagementPolicy"] = refused
    else:
        objects["/policies/defaultAppManagementPolicy"] = default
    if custom == "refused":
        errors[base] = refused
    if targets == "refused":
        errors[f"{base}/custom-1/appliesTo"] = refused
    secrets = [{"keyId": "k", "startDateTime": "2025-01-01T00:00:00Z", "endDateTime": "2035-01-01T00:00:00Z"}] if old_secret else []
    lists = {
        "/policies/permissionGrantPolicies": [{"id": "microsoft-user-default-low", "displayName": "Low"}], "beta:/settings": [],
        base: [custom] if isinstance(custom, dict) else [], "/servicePrincipals": [],
        "/applications": [{"id": "app-1", "appId": "a-1", "displayName": "App", "signInAudience": "AzureADMyOrg",
                           "createdDateTime": "2024-01-01T00:00:00Z", "passwordCredentials": secrets}],
        **({f"{base}/custom-1/appliesTo": [{"id": target} for target in targets]} if targets != "refused" else {}),
    }
    return run_collectors(monkeypatch, tmp_path, FakeGraph(lists=lists, objects=objects, errors=errors), "consent_policy,app_credentials")[1]


def _control(run_dir: Path) -> dict[str, Any]:
    pack = load(run_dir, "reports/report-pack.json")
    alignment = pack.get("baseline_alignment") or pack["summary"]["baseline_alignment"]
    return next(row for row in alignment["frameworks"]["cis_m365_v7"]["controls"] if row["control_id"] == "5.1.5.4")


def _assess(run_dir: Path) -> str:
    sections = project_run(run_dir).rule_sections
    return assess("MS.AAD.5.6v1", {key: sections[key] for key in ("default_app_management_policy", "app_management_policies")})["verdict"]


BLOCKED, OPEN = _entry("passwordAddition"), _entry("passwordAddition", state="disabled")
EXEMPT = _entry(state="disabled")
ACTORS = {"customSecurityAttributes": [{"id": "x", "operator": "equals", "value": True}]}


def _keys(*rows: dict[str, Any]) -> dict[str, Any]:
    policy = _policy([_entry()])
    policy["applicationRestrictions"]["keyCredentials"] = list(rows)
    return policy


# name: (default policy, custom policy, its apps) -> status of the control, verdict of assess
CASES: dict[str, tuple[Any, Any, Any, str, str]] = {
    "cap of 90 days": (_policy([_entry(days="P90D")]), None, (), "pass", "met"),
    "cap of 180 days": (_policy([_entry()]), None, (), "pass", "met"),
    "cap of 182 days": (_policy([_entry(days="P182D")]), None, (), "fail", "not_met"),
    "cap of 180 days with final newline": (_policy([_entry(days="P180D\n")]), None, (), "pass", "met"),
    "cap of 365 days": (_policy([_entry(days="P365D")]), None, (), "fail", "not_met"),
    "cap of 730 days": (_policy([_entry(days="P730D")]), None, (), "fail", "not_met"),
    "policy switched off": (_policy(enabled=False), None, (), "fail", "not_met"),
    "policy switched off with a cap in it": (_policy([_entry()], enabled=False), None, (), "fail", "not_met"),
    "restriction not enabled": (_policy([_entry(state="disabled")]), None, (), "fail", "not_met"),
    "service principals not restricted": (_policy([_entry()], [_entry(state="disabled")]), None, (), "fail", "not_met"),
    "only apps created after a date": (_policy([_entry(after="2025-01-01T00:00:00Z")]), None, (), "fail", "not_met"),
    "a custom policy exempts an app": (_policy([_entry()]), _custom(EXEMPT), ("app-1",), "fail", "not_met"),
    "a custom policy allows an app 365 days": (_policy([_entry()]), _custom(_entry(days="P365D")), ("app-1",), "fail", "not_met"),
    "a custom exemption without an app": (_policy([_entry()]), _custom(EXEMPT), (), "pass", "met"),
    "a custom exemption that is off": (_policy([_entry()]), _custom(EXEMPT, enabled=False), ("app-1",), "pass", "met"),
    # A limit that binds nobody is no limit to judge, whatever its length.
    "a longer custom limit that is off": (_policy([_entry()]), _custom(_entry(days="P365D"), enabled=False), ("app-1",), "pass", "met"),
    "a longer custom limit without an app": (_policy([_entry()]), _custom(_entry(days="P365D")), (), "pass", "met"),
    "a custom limit of 181 days without an app": (_policy([_entry()]), _custom(_entry(days="P181D")), (), "pass", "met"),
    "a longer limit where new passwords are blocked": (_policy([BLOCKED, _entry(days="P365D")], [OPEN, _entry()]), None, (), "pass", "met"),
    "a custom policy without a lifetime": (_policy([_entry()]), _custom(BLOCKED), ("app-1",), "pass", "met"),
    "new passwords blocked for applications only": (_policy([BLOCKED], [OPEN, _entry()]), None, (), "pass", "met"),
    # Graph returned both lists and no lifetime is in them: the report says so, assess leaves the entry open.
    "no lifetime restriction": (_policy(), None, (), "fail", "not_assessed"),
    "applications only": (_policy([_entry()], []), None, (), "fail", "not_assessed"),
    "service principals only": (_policy([], [_entry()]), None, (), "fail", "not_assessed"),
    # CISA accepts 181 days; whether CIS does is not settled.
    "cap of 181 days": (_policy([_entry(days="P181D")]), None, (), "not_assessed", "met"),
    "cap of 181 days with a leading zero": (_policy([_entry(days="P0181D")]), None, (), "not_assessed", "met"),
    "cap of 181 days with final newline": (_policy([_entry(days="P181D\n")]), None, (), "not_assessed", "met"),
    "cap of 181 days with a leading zero and final newline": (_policy([_entry(days="P0181D\n")]), None, (), "not_assessed", "met"),
    "a custom limit of 181 days for an app": (_policy([_entry()]), _custom(_entry(days="P181D")), ("app-1",), "not_assessed", "met"),
    "new passwords blocked everywhere": (_policy([BLOCKED]), None, (), "not_assessed", "not_applicable"),
    "new passwords blocked, principals unknown": (_policy([BLOCKED], []), None, (), "not_assessed", "not_assessed"),
    # Without a lifetime it matters whether a password can be added at all, and that could not be read.
    "no lifetime, block without a date": (_policy([_entry("passwordAddition", after=None)]), None, (), "not_assessed", "not_assessed"),
    "no lifetime, block in an unknown state": (_policy([_entry("passwordAddition", state="unknownFutureValue")]), None, (), "not_assessed", "not_assessed"),
    "no lifetime, custom block without a date": (
        _policy([BLOCKED]), _custom(_entry("passwordAddition", after=None)), ("app-1",), "not_assessed", "not_assessed"),
    "no lifetime, custom block without a switch": (_policy([BLOCKED]), _custom(BLOCKED, enabled=None), ("app-1",), "not_assessed", "not_assessed"),
    "no lifetime, block that is off": (_policy([OPEN]), None, (), "fail", "not_assessed"),
    "no lifetime for principals, whose block has no date": (
        _policy([OPEN, _entry()], [_entry("passwordAddition", after=None)]), None, (), "not_assessed", "not_assessed"),
    "no lifetime, a custom policy opens the block": (_policy([BLOCKED]), _custom(OPEN), ("app-1",), "fail", "not_assessed"),
    # An exemption from a certificate restriction weakens no password cap; assess withholds the whole policy for it.
    "some actors exempt from a key restriction": (_keys({"restrictionType": "asymmetricKeyLifetime", "state": "enabled", "excludeActors": ACTORS}),
                                                  None, (), "pass", "not_assessed"),
    "policy refused": ("refused", None, (), "not_assessed", "not_assessed"),
    "custom policies refused": (_policy([_entry()]), "refused", (), "not_assessed", "not_assessed"),
    "targets refused": (_policy([_entry()]), _custom(EXEMPT), "refused", "not_assessed", "not_assessed"),
    "more targets than are read": (_policy([_entry()]), _custom(EXEMPT), tuple(f"app-{n}" for n in range(60)), "not_assessed", "not_assessed"),
    "no switch": (_policy([_entry()], enabled=None), None, (), "not_assessed", "not_assessed"),
    "no restrictions returned": (_policy("absent", "absent"), None, (), "not_assessed", "not_assessed"),
    "unknown state": (_policy([_entry(state="audit")]), None, (), "not_assessed", "not_assessed"),
    "no date": (_policy([_entry(after=None)]), None, (), "not_assessed", "not_assessed"),
    "no lifetime value": (_policy([_entry(days=None)]), None, (), "not_assessed", "not_assessed"),
    "lifetime in months": (_policy([_entry(days="P6M")]), None, (), "not_assessed", "not_assessed"),
    "some actors exempt": (_policy([_entry(excludeActors=ACTORS)]), None, (), "not_assessed", "not_assessed"),
}


@pytest.mark.parametrize("case", CASES)
def test_the_control_follows_the_policy_and_never_contradicts_assess(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str) -> None:
    default, custom, targets, status, verdict = CASES[case]
    run_dir = _run(tmp_path, monkeypatch, default, custom, targets)
    control = _control(run_dir)
    assert (control["status"], _assess(run_dir)) == (status, verdict)
    assert [rule["rule_id"] for rule in control["rule_statuses"]] == [RULE]
    raised = [row for row in load(run_dir, "findings/findings.json") if row["rule_id"] == RULE]
    assert len(raised) == (status == "fail")
    if status == "not_assessed":
        assert control["rule_statuses"][0]["reason"]
    # Whatever the case: neither says yes where the other says no.
    assert (status, verdict) not in {("pass", "not_met"), ("fail", "met")}
    assert (status, verdict) != ("pass", "not_assessed") or case == "some actors exempt from a key restriction"


def test_an_old_secret_keeps_its_finding_and_leaves_the_control_alone(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run_dir = _run(tmp_path, monkeypatch, _policy([_entry()]), old_secret=True)
    old = [row for row in load(run_dir, "findings/findings.json") if row["rule_id"] == "app_credentials.secret_long_validity"]
    assert len(old) == 1 and "cis_m365_v7" not in old[0]["framework_mappings"]
    assert _control(run_dir)["status"] == "pass"


def _payload(**sections: Any) -> dict[str, Any]:
    return {"defaultAppManagementPolicy": _policy([_entry()]), "appManagementPolicies": {"value": []}, **sections}


@pytest.mark.parametrize("sections", [
    {"defaultAppManagementPolicy": None},
    {"defaultAppManagementPolicy": {"error": "refused"}},
    {"defaultAppManagementPolicy": {**_policy(), "applicationRestrictions": []}},
    {"defaultAppManagementPolicy": {**_policy(), "applicationRestrictions": "none"}},
    {"defaultAppManagementPolicy": {**_policy(), "applicationRestrictions": {"passwordCredentials": "none"}}},
    {"defaultAppManagementPolicy": {**_policy(), "applicationRestrictions": {}}},
    {"defaultAppManagementPolicy": _policy([{}])},
    {"defaultAppManagementPolicy": _policy([{"restrictionType": None, "state": "enabled"}])},
    {"defaultAppManagementPolicy": _policy([_entry("unknownFutureValue")])},
    {"defaultAppManagementPolicy": _policy(["passwordLifetime"])},
    {"appManagementPolicies": None},
    {"appManagementPolicies": {"value": [], "status": "partial"}},
    *({"appManagementPolicies": {"value": [], "status": "ok", marker: value}} for marker, value in (
        ("collection_truncated", True), ("bounded_sample", True), ("incomplete", True), ("partial", True), ("error_class", "x"),
        ("complete", False), ("collection_status", "not_collected"), ("read_state", "failed"), ("sample_truncated", True),
        ("truncation_reason", "x"), ("@odata.nextLink", "https://graph.microsoft.com/v1.0/x"), ("chunk_files", ["x"]),
    )),
    *({"defaultAppManagementPolicy": {**_policy([_entry()]), marker: True}} for marker in ("incomplete", "partial")),
    {"appManagementPolicies": {"value": [{**_custom(), "partial": True}]}, "appManagementPolicyAppliesTo": {
        "value": [{"policyId": "custom-1", "appliesTo": [], "appliesToTruncated": False}]}},
    {"appManagementPolicies": {"value": [{**_custom(EXEMPT), "id": None}]}, "appManagementPolicyAppliesTo": {
        "value": [{"policyId": None, "appliesTo": [], "appliesToTruncated": False}]}},
    {"appManagementPolicies": {"value": [_custom(EXEMPT)]}, "appManagementPolicyAppliesTo": {
        "value": [{"policyId": "custom-1", "appliesTo": [{"id": ""}], "appliesToTruncated": False}]}},
    # Listed twice: the second row must not hide the application of the first.
    {"appManagementPolicies": {"value": [_custom(EXEMPT)]}, "appManagementPolicyAppliesTo": {
        "value": [{"policyId": "custom-1", "appliesTo": ids, "appliesToTruncated": False} for ids in ([{"id": "app-1"}], [])]}},
    {"appManagementPolicies": {"value": [_custom(EXEMPT)]}},
    {"appManagementPolicies": {"value": [_custom(EXEMPT)]}, "appManagementPolicyAppliesTo": {"value": []}},
    {"appManagementPolicies": {"value": [_custom(EXEMPT)]}, "appManagementPolicyAppliesTo": {
        "value": [{"policyId": "custom-1", "appliesTo": [{"id": "a"}], "appliesToTruncated": True}]}},
    {"appManagementPolicies": {"value": [_custom(EXEMPT)]}, "appManagementPolicyAppliesTo": {
        "value": [{"policyId": "custom-1", "appliesTo": ["a"], "appliesToTruncated": False}]}},
])
def test_an_answer_that_cannot_be_read_decides_nothing(sections: dict[str, Any]) -> None:
    assert app_lifetime_cap(_payload(**sections))["lifetime_cap"] == "unknown"


def test_the_readable_payload_beside_them_is_a_cap() -> None:
    assert app_lifetime_cap(_payload())["lifetime_cap"] == "capped"


@pytest.mark.parametrize("value", [[], {}, True, None, ""])
def test_malformed_policy_status_and_id_withhold_the_cap(value: Any) -> None:
    expected = {"lifetime_cap": "unknown", "lifetime_cap_reason": "app_management_policy_not_read"}
    assert app_lifetime_cap(_payload(appManagementPolicies={"value": [], "status": value})) == expected
    assert app_lifetime_cap(_payload(
        appManagementPolicies={"value": [{**_custom(), "id": value}]},
        appManagementPolicyAppliesTo={"value": [{"policyId": "custom-1", "appliesTo": [], "appliesToTruncated": False}]},
    )) == expected


def test_a_run_from_before_the_field_is_not_assessed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from azure_tenant_audit.baselines import _inputs_gap

    assert _inputs_gap(RULE, {"consent_policy_objects": {"records": [{"source_name": "adminConsentRequestPolicy", "is_enabled": True}]}}) == (
        "app_management_policy_not_read")
    assert _inputs_gap(RULE, None) == "inputs_not_available"
