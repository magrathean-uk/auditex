"""CIS M365 v8 strength criteria and evidence gaps, using only synthetic Graph replies."""
from __future__ import annotations

from copy import deepcopy
from typing import Any

import pytest

from azure_tenant_audit.baselines import build_baseline_alignment, rule_inputs_gap
from azure_tenant_audit.cis_authentication_strength import (
    FINDING_RULES,
    MFA_STRENGTH,
    PHISHING_RESISTANT,
)
from azure_tenant_audit.conditional_access_plans import (
    PLAN_RULES,
    PLANS,
    withheld_rules,
)
from azure_tenant_audit.findings import build_findings
from azure_tenant_audit.normalize import build_normalized_snapshot

MFA_ID = "00000000-0000-0000-0000-000000000002"
PASSWORDLESS_ID = "00000000-0000-0000-0000-000000000003"
PHISHING_RESISTANT_ID = "00000000-0000-0000-0000-000000000004"
CUSTOM_ID = "a0000000-0000-4000-8000-000000000001"
OTHER_ROLE = "a0000000-0000-4000-8000-000000000002"
EMERGENCY = "a0000000-0000-4000-8000-000000000003"
COMPLETE_PLANS = {PLANS: {"value": []}}
MISSING_PLANS: dict[str, Any] = {}
ENABLED_PLAN = {
    PLANS: {"value": [{"id": "synthetic-plan"}]},
    PLAN_RULES: {"value": [{"planId": "synthetic-plan", "rules": [{"id": "synthetic-rule", "state": "enabled"}]}]},
}


def _policy(strength_id: str = PHISHING_RESISTANT_ID) -> dict[str, Any]:
    return {
        "id": "synthetic-policy",
        "state": "enabled",
        "conditions": {"users": {"includeUsers": ["All"]}, "applications": {"includeApplications": ["All"]}, "clientAppTypes": ["all"]},
        "grantControls": {"authenticationStrength": {"id": strength_id}},
    }


def _snapshot(
    *policies: dict[str, Any], definitions: dict[str, Any] | None = None,
    plans: dict[str, Any] | None = None, coverage: dict[str, Any] | None = None, operator: bool = False,
    policy_reply: dict[str, Any] | None = None, security_defaults: bool = False,
) -> dict[str, Any]:
    return build_normalized_snapshot(
        tenant_name="example", run_id="synthetic",
        collector_payloads={
            "identity": {"users": {"value": [{"id": EMERGENCY, "userPrincipalName": "emergency@example.invalid"}]}},
            "conditional_access": {
                "conditionalAccessPolicies": {"value": list(policies)} if policy_reply is None else policy_reply,
                "authenticationStrengthPolicies": {"value": []} if definitions is None else definitions,
                "identitySecurityDefaultsEnforcementPolicy": {"isEnabled": security_defaults},
                **(COMPLETE_PLANS if plans is None else plans),
            },
        },
        coverage_rows=[{"collector": "conditional_access", "name": "conditionalAccessPolicies", **coverage}] if coverage else [],
        break_glass_accounts=[EMERGENCY] if operator else None,
    )


def _verdicts(snapshot: dict[str, Any]) -> dict[str, Any]:
    return {row["control"]: row for row in snapshot["identity_control_verdicts"]["records"]}


def _assert(snapshot: dict[str, Any], mfa: str, phishing_resistant: str) -> None:
    records = _verdicts(snapshot)
    findings = {finding["rule_id"]: finding for finding in build_findings([], normalized_snapshot=snapshot)}
    for control, verdict in ((MFA_STRENGTH, mfa), (PHISHING_RESISTANT, phishing_resistant)):
        record = records[control]
        rule = FINDING_RULES[control]
        assert record["verdict"] == verdict
        assert bool(rule_inputs_gap(rule, snapshot)) == (verdict == "unknown")
        assert (rule in findings) == (verdict == "not_enforced")
        if verdict == "not_enforced":
            assert findings[rule]["severity"] == "high"
            assert findings[rule]["evidence_refs"][0]["record_key"] == record["key"]


@pytest.mark.parametrize(
    ("strength", "phishing"),
    [(MFA_ID, "not_enforced"), (PASSWORDLESS_ID, "not_enforced"), (PHISHING_RESISTANT_ID, "enforced")],
)
def test_built_in_strengths_have_different_requirements(strength: str, phishing: str) -> None:
    _assert(_snapshot(_policy(strength)), "enforced", phishing)


@pytest.mark.parametrize(("evidence", "expected"), [
    ("no_policies", ("fail", "fail")),
    ("basic_mfa_strength", ("pass", "fail")),
    ("unread_policies", ("not_assessed", "not_assessed")),
])
def test_saved_strength_verdicts_decide_baseline_status_without_findings(evidence: str, expected: tuple[str, str]) -> None:
    if evidence == "no_policies":
        snapshot = _snapshot()
    elif evidence == "basic_mfa_strength":
        snapshot = _snapshot(_policy(MFA_ID))
    else:
        snapshot = _snapshot(policy_reply={"value": [], "collection_truncated": True})
    ledger = [{"collector": "conditional_access", "coverage_status": "complete_exact_scope"}]

    alignment = build_baseline_alignment([], normalized_snapshot=snapshot, coverage_ledger=ledger)

    controls = {row["control_id"]: row["status"] for row in alignment["frameworks"]["cis_m365_v8"]["controls"]}
    assert (controls["5.2.2.1"], controls["5.2.2.2"]) == expected


def test_an_ordinary_mfa_grant_and_security_defaults_do_not_supply_a_strength() -> None:
    policy = _policy()
    policy["grantControls"] = {"builtInControls": ["mfa"], "operator": "OR"}
    snapshot = _snapshot(policy, security_defaults=True)
    assert _verdicts(snapshot)["effective_mfa"]["verdict"] == "enforced"
    _assert(snapshot, "not_enforced", "not_enforced")


@pytest.mark.parametrize(
    ("modes", "verdict"),
    [
        (["fido2", "windowsHelloForBusiness", "x509CertificateMultiFactor"], "enforced"),
        (["fido2", "password, sms"], "not_enforced"),
        (["fido2", "x509CertificateSingleFactor"], "not_enforced"),
        (["fido2", "unknownFutureValue"], "unknown"),
        (["fido2", ""], "unknown"),
        ("fido2", "unknown"),
        ([], "unknown"),
        (None, "unknown"),
    ],
)
def test_custom_combinations_are_proven_separately(modes: Any, verdict: str) -> None:
    definition = {"id": CUSTOM_ID, "policyType": "custom", "requirementsSatisfied": "mfa", "allowedCombinations": modes}
    _assert(_snapshot(_policy(CUSTOM_ID), definitions={"value": [definition]}), "not_enforced", verdict)


def test_an_embedded_strength_can_be_sufficient_but_conflicting_definitions_hold_it_open() -> None:
    policy = _policy(CUSTOM_ID)
    policy["grantControls"]["authenticationStrength"]["allowedCombinations"] = ["fido2"]
    _assert(_snapshot(policy, definitions={"error": "refused"}), "not_enforced", "enforced")
    _assert(_snapshot(policy, definitions={"value": [{"id": CUSTOM_ID, "allowedCombinations": ["password, sms"]}]}),
            "not_enforced", "unknown")
    _assert(_snapshot(_policy(), definitions={"value": [{"id": PHISHING_RESISTANT_ID, "allowedCombinations": ["sms"]}]}),
            "enforced", "unknown")


@pytest.mark.parametrize("operator", ["AND", "OR", None, "future"])
def test_every_additional_grant_must_require_the_strength(operator: str | None) -> None:
    policy = _policy()
    policy["grantControls"].update(termsOfUse=["synthetic-terms"], operator=operator)
    expected = {"AND": "enforced", "OR": "not_enforced", None: "unknown", "future": "unknown"}[operator]
    _assert(_snapshot(policy), expected, expected)


@pytest.mark.parametrize(
    ("control", "expected"),
    [("compliantDevice", "enforced"), ("mfa", "unknown"), ("futureGrant", "unknown"), ("riskRemediation", "not_enforced")],
)
def test_only_supported_additional_grants_can_accompany_an_all_user_strength(control: str, expected: str) -> None:
    policy = _policy()
    policy["grantControls"].update(builtInControls=[control], operator="AND")
    _assert(_snapshot(policy), expected, expected)


@pytest.mark.parametrize(
    ("conditions", "expected"),
    [
        ({"users": {"includeUsers": ["someone"]}}, "not_enforced"),
        ({"applications": {"includeApplications": ["Office365"]}}, "not_enforced"),
        ({"applications": {"includeApplications": ["All"], "excludeApplications": ["a-resource"]}}, "not_enforced"),
        ({"applications": {"includeApplications": ["All"], "applicationFilter": {"mode": "exclude", "rule": "example"}}}, "not_enforced"),
        ({"applications": {"includeApplications": ["All"], "applicationFilter": {"mode": "include", "rule": "example"}}}, "not_enforced"),
        ({"applications": {"includeApplications": ["All"], "applicationFilter": {"mode": "exclude"}},}, "unknown"),
        ({"clientAppTypes": ["browser", "mobileAppsAndDesktopClients"]}, "not_enforced"),
        ({"platforms": {"includePlatforms": ["windows"]}}, "not_enforced"),
        ({"locations": {"includeLocations": ["All"], "excludeLocations": ["a-location"]}}, "not_enforced"),
        ({"userRiskLevels": ["high"]}, "not_enforced"),
        ({"authenticationFlows": {"transferMethods": "deviceCodeFlow"}}, "not_enforced"),
        ({"authenticationFlows": {"transferMethods": "none"}}, "enforced"),
        ({"futureNarrowing": "something"}, "unknown"),
        ({"devices": {"deviceFilter": {"mode": "include", "rule": "example"}}}, "not_enforced"),
        ({"clientAppTypes": {"all": True}}, "unknown"),
        ({"users": {"includeUsers": ["All"], "excludeGroups": "malformed"}}, "unknown"),
    ],
)
def test_narrowed_and_unread_scopes_are_distinct(conditions: dict[str, Any], expected: str) -> None:
    policy = _policy()
    policy["conditions"].update(conditions)
    _assert(_snapshot(policy), expected, expected)


@pytest.mark.parametrize("state", ["disabled", "enabledForReportingButNotEnforced", "unknownFutureValue"])
def test_only_enabled_policies_enforce_a_strength(state: str) -> None:
    policy = {**_policy(), "state": state}
    expected = "unknown" if state == "unknownFutureValue" else "not_enforced"
    _assert(_snapshot(policy), expected, expected)


@pytest.mark.parametrize("operator", [False, True])
def test_excluded_users_require_documentary_review_even_when_identified(operator: bool) -> None:
    policy = _policy()
    policy["conditions"]["users"]["excludeUsers"] = [EMERGENCY]
    snapshot = _snapshot(policy, operator=operator)
    _assert(snapshot, "unknown", "unknown")
    reason = "emergency_access_exclusion_review_unverified" if operator else "principal_exclusion_review_unverified"
    assert rule_inputs_gap(FINDING_RULES[MFA_STRENGTH], snapshot) == reason


def test_group_and_guest_exclusions_and_only_documented_sync_role_exceptions() -> None:
    policy = _policy()
    users = policy["conditions"]["users"]
    users["excludeRoles"] = ["d29b2b05-8046-44ba-8758-1e26182fcf32", "a92aed5d-d78a-4d16-b381-09adb37eb3b0"]
    _assert(_snapshot(policy), "enforced", "enforced")
    users["excludeGroups"] = ["synthetic-group"]
    _assert(_snapshot(policy), "unknown", "unknown")
    users.pop("excludeGroups")
    users["excludeGuestsOrExternalUsers"] = {
        "guestOrExternalUserTypes": "b2bCollaborationGuest", "externalTenants": {"membershipKind": "all"},
    }
    _assert(_snapshot(policy), "unknown", "unknown")
    users["excludeRoles"].append(OTHER_ROLE)
    _assert(_snapshot(policy), "not_enforced", "not_enforced")


def test_qualifying_policy_must_stand_on_its_own() -> None:
    first = _policy()
    first["conditions"]["users"]["excludeUsers"] = ["synthetic-user-one"]
    second = deepcopy(first)
    second["id"] = "second-policy"
    second["conditions"]["users"]["excludeUsers"] = ["synthetic-user-two"]
    snapshot = _snapshot(first, second)
    _assert(snapshot, "unknown", "unknown")
    assert _verdicts(snapshot)["effective_mfa"]["verdict"] == "enforced"
    third = {**_policy(), "id": "third-policy"}
    _assert(_snapshot(first, second, third), "enforced", "enforced")


@pytest.mark.parametrize(
    "reply",
    [
        {"value": [], "collection_truncated": True},
        {"value": [], "bounded_sample": True},
        {"value": [], "@odata.nextLink": "https://example.invalid"},
        {"value": [], "status": "partial"},
        {"value": [], "status": "failed", "error_class": "insufficient_permissions"},
        {"item_count": 0},
        {"value": "malformed"},
    ],
)
def test_incomplete_inventory_cannot_prove_absence(reply: dict[str, Any]) -> None:
    _assert(_snapshot(policy_reply=reply), "unknown", "unknown")


def test_cases_of_one_policy_id_cannot_give_conflicting_verdicts() -> None:
    first = _policy()
    other = {**_policy(), "id": first["id"].upper(), "state": "disabled"}
    _assert(_snapshot(first, other), "unknown", "unknown")


def test_coverage_ledger_failure_withholds_an_apparently_complete_reply() -> None:
    _assert(_snapshot(_policy(), coverage={"status": "failed"}), "unknown", "unknown")


@pytest.mark.parametrize(("plans", "state"), [(MISSING_PLANS, "not_collected"), (ENABLED_PLAN, "enabled_rule")])
def test_unread_or_enabled_plans_can_change_only_an_unmet_answer(plans: dict[str, Any], state: str) -> None:
    snapshot = _snapshot(_policy(MFA_ID), plans=plans)
    _assert(snapshot, "enforced", "unknown")
    assert rule_inputs_gap(FINDING_RULES[PHISHING_RESISTANT], snapshot) == f"policy_plans_{state}"
    withheld = {record.rule_id: record.state for record in withheld_rules(snapshot)}
    assert withheld.get(FINDING_RULES[PHISHING_RESISTANT]) == (state if state == "enabled_rule" else None)


def test_old_normalized_bundle_needs_a_v8_verdict_record() -> None:
    old_bundle = {"identity_control_verdicts": {"records": [{"control": "effective_mfa", "verdict": "enforced"}]}}
    for rule in FINDING_RULES.values():
        assert rule_inputs_gap(rule, old_bundle).startswith("verdict_not_collected:")


def test_unfamiliar_record_state_cannot_be_a_pass() -> None:
    damaged = {"identity_control_verdicts": {"records": [{"control": MFA_STRENGTH, "verdict": "unexpected"}]}}
    assert rule_inputs_gap(FINDING_RULES[MFA_STRENGTH], damaged) == f"verdict_unknown:{MFA_STRENGTH}"
