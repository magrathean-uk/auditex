"""Breach sweep B3: inbox-rule and Conditional Access rules."""
from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest

from azure_tenant_audit import breach
from azure_tenant_audit.breach import conditional_access, mail
from azure_tenant_audit.conditional_access_audit import minimise_ca_audit_row
from azure_tenant_audit.findings import build_findings
from azure_tenant_audit.normalize import build_normalized_snapshot

NOW = datetime(2026, 11, 29, tzinfo=UTC)


def _rule(**over: object) -> dict[str, object]:
    base = {"rule_id": "r1", "user_id": "u1", "user_principal_name": "a@contoso.example", "display_name": "Forward",
            "is_enabled": True, "forwards_externally": False, "forwards_internally": False, "external_recipients": [],
            "internal_recipients": [], "hide_from_user": False, "delete_action": False}
    base.update(over)
    return base


def _mail_snapshot(*rules: dict[str, object]) -> dict:
    payloads = {"mailbox_forwarding": {"messageRules": {"value": list(rules)}, "mailboxSettings": {"value": []}}}
    return build_normalized_snapshot(tenant_name="acme", run_id="r", collector_payloads=payloads)


def _ids(snapshot: dict) -> set[str]:
    return {f["rule_id"] for f in breach.run_rules(snapshot, now=NOW) if breach.is_breach_rule(f["rule_id"])}


def test_forward_and_hide_flags_only_the_combination() -> None:
    both = _mail_snapshot(_rule(forwards_externally=True, external_recipients=["x@evil.example"], delete_action=True))
    assert mail.FORWARD_AND_HIDE in _ids(both)
    only_forward = _mail_snapshot(_rule(forwards_externally=True, external_recipients=["x@evil.example"]))
    only_delete = _mail_snapshot(_rule(delete_action=True))
    assert mail.FORWARD_AND_HIDE not in _ids(only_forward) | _ids(only_delete)
    off = _mail_snapshot(_rule(forwards_externally=True, delete_action=True, is_enabled=False))
    assert _ids(off) == set()


def test_obscure_name_needs_hiding_and_an_unreadable_name() -> None:
    assert mail.OBSCURE_NAME in _ids(_mail_snapshot(_rule(display_name=" .. ", hide_from_user=True)))
    assert mail.OBSCURE_NAME in _ids(_mail_snapshot(_rule(display_name="", delete_action=True)))
    assert mail.OBSCURE_NAME not in _ids(_mail_snapshot(_rule(display_name="Newsletters", delete_action=True)))
    assert mail.OBSCURE_NAME not in _ids(_mail_snapshot(_rule(display_name="..")))


@pytest.mark.parametrize(("name", "expected"), [
    ("\u3164", {"breach.inbox_rule_obscure_name"}),
    ("\uffa0", {"breach.inbox_rule_obscure_name"}),
    ("\u115f", {"breach.inbox_rule_obscure_name"}),
    ("\u1160", {"breach.inbox_rule_obscure_name"}),
    ("\U00013441", {"breach.inbox_rule_obscure_name"}),
    ("\U00013442", {"breach.inbox_rule_obscure_name"}),
    ("\u2800", {"breach.inbox_rule_obscure_name"}),
    ("\u034f", {"breach.inbox_rule_obscure_name"}),
    ("\u180e", {"breach.inbox_rule_obscure_name"}),
    ("\u2028\u00a0", {"breach.inbox_rule_obscure_name"}),
    ("\u0301", {"breach.inbox_rule_obscure_name"}),
    ("\u200b", {"breach.inbox_rule_obscure_name"}),
    (".", {"breach.inbox_rule_obscure_name"}),
    ("📬", {"breach.inbox_rule_obscure_name"}),
    ("뉴스레터", set()),
    ("\u3164뉴스레터", set()),
])
def test_obscure_name_uses_visible_letters_and_numbers(name, expected) -> None:
    assert _ids(_mail_snapshot(_rule(display_name=name, delete_action=True))) == expected


def test_unknown_hide_state_is_not_assessed_never_clear() -> None:
    snapshot = _mail_snapshot(_rule(forwards_externally=True, hide_from_user_state="unknown", display_name=""))
    assert _ids(snapshot) == set()
    assert mail.gaps(snapshot) == {mail.FORWARD_AND_HIDE: "hide_state_unknown", mail.OBSCURE_NAME: "hide_state_unknown"}
    assert mail.gaps({}) == {mail.FORWARD_AND_HIDE: "section_absent", mail.OBSCURE_NAME: "section_absent"}
    assert mail.gaps(_mail_snapshot(_rule())) == {}


def _policy(pid: str, modified: str, *, state: str = "enabled", exclude: list[str] | None = None,
            grant: list[str] | None = None) -> dict[str, object]:
    return {"id": pid, "displayName": pid, "state": state, "modifiedDateTime": modified,
            "conditions": {"users": {"includeUsers": ["All"], "excludeUsers": exclude or []}},
            "grantControls": {"operator": "OR", "builtInControls": grant if grant is not None else ["mfa"]}}


def _ca_snapshot(policies: list[dict[str, object]], break_glass: str | None = None, *, audit: dict | None = None) -> dict:
    payloads = {"conditional_access": {"conditionalAccessPolicies": {"value": policies}}}
    if audit is not None:
        payloads["security"] = {"breachAudits": audit}
    return build_normalized_snapshot(tenant_name="acme", run_id="r", collector_payloads=payloads,
                                     break_glass_accounts=[break_glass] if break_glass else None)


def test_ca_exclusion_recent_window_state_and_break_glass() -> None:
    recent, old = "2026-11-20T10:00:00Z", "2026-08-01T10:00:00Z"
    hit = _ca_snapshot([_policy("p1", recent, exclude=["user-1"])])
    assert conditional_access.RULE_ID in _ids(hit)
    assert _ids(_ca_snapshot([_policy("p1", old, exclude=["user-1"])])) == set()
    assert _ids(_ca_snapshot([_policy("p1", recent, exclude=["user-1"], state="disabled")])) == set()
    assert _ids(_ca_snapshot([_policy("p1", recent, exclude=["user-1"], grant=[])])) == set()
    assert _ids(_ca_snapshot([_policy("p1", recent)])) == set()
    only_bg = _ca_snapshot([_policy("p1", recent, exclude=["00000000-0000-0000-0000-0000000000b1"])], break_glass="00000000-0000-0000-0000-0000000000b1")
    assert _ids(only_bg) == set()
    mixed = _ca_snapshot([_policy("p1", recent, exclude=["00000000-0000-0000-0000-0000000000b1", "user-1"])], break_glass="00000000-0000-0000-0000-0000000000b1")
    assert conditional_access.RULE_ID in _ids(mixed)
    assert conditional_access.gaps({}) == {conditional_access.RULE_ID: "section_absent"}
    assert conditional_access.gaps(hit) == {}


def test_breach_findings_reach_build_findings_with_templates() -> None:
    snapshot = _mail_snapshot(_rule(forwards_externally=True, external_recipients=["x@evil.example"], delete_action=True))
    rows = [f for f in build_findings([], normalized_snapshot=snapshot, now=NOW) if f["rule_id"] == mail.FORWARD_AND_HIDE]
    assert rows and rows[0]["category"] == "persistence" and rows[0]["description"] and rows[0]["framework_mappings"]


def test_ca_recency_is_judged_per_policy_and_every_grant_control_counts() -> None:
    recent = "2026-11-20T10:00:00Z"
    dated, undated = _policy("p1", recent, exclude=["user-1"]), _policy("p2", "", exclude=["user-2"])
    # One dated policy cannot mask another relevant policy with no readable modified time.
    assert conditional_access.gaps(_ca_snapshot([dated, undated])) == {conditional_access.RULE_ID: "modified_time_unavailable"}
    assert conditional_access.gaps(_ca_snapshot([_policy("p3", "not a date", exclude=["user-3"])])) == {
        conditional_access.RULE_ID: "modified_time_unavailable"}
    # An undated policy that is off, report-only or excludes nobody is not relevant.
    for quiet in (_policy("p2", "", exclude=["user-2"], state="disabled"), _policy("p2", ""),
                  _policy("p2", "", exclude=["user-2"], state="enabledForReportingButNotEnforced")):
        assert conditional_access.gaps(_ca_snapshot([dated, quiet])) == {}
    # An authentication strength or terms of use enforces the policy as much as a built-in control.
    strength = _policy("p4", recent, exclude=["user-4"], grant=[])
    strength["grantControls"]["authenticationStrength"] = {"id": "00000000-0000-0000-0000-000000000004"}
    terms = _policy("p5", recent, exclude=["user-5"], grant=[])
    terms["grantControls"]["termsOfUse"] = ["tou-1"]
    for policy in (strength, terms):
        assert conditional_access.RULE_ID in _ids(_ca_snapshot([policy]))
    undated_strength = _policy("p6", "", exclude=["user-6"], grant=[])
    undated_strength["grantControls"]["authenticationStrength"] = {"id": "00000000-0000-0000-0000-000000000006"}
    assert conditional_access.gaps(_ca_snapshot([undated_strength])) == {conditional_access.RULE_ID: "modified_time_unavailable"}


_POLICY = "00000000-0000-0000-0000-0000000000a1"
_OTHER_POLICY = "00000000-0000-0000-0000-0000000000a2"
_EXCLUDED = "00000000-0000-0000-0000-0000000000b1"
_OTHER = "00000000-0000-0000-0000-0000000000b2"
_ACTIVITY = "Update conditional access policy"
_RECENT = "2026-11-20T10:00:00Z"


def _diff(old: dict, new: dict) -> dict:
    return {
        "displayName": "ConditionalAccessPolicy",
        "oldValue": json.dumps({"conditions": {"users": old}}),
        "newValue": json.dumps({"conditions": {"users": new}}),
    }


def _audit(prop: dict, *, policy_id: str = _POLICY, time: str = _RECENT, result: str = "success") -> dict:
    return {
        "window_start": "2026-10-30T00:00:00Z",
        "window_end": "2026-11-29T00:00:00Z",
        "covered_start": "2026-10-30T00:00:00Z",
        "retention_days": 30,
        "activities": [{"activity": _ACTIVITY, "status": "ok", "item_count": 1}],
        "value": [{
            "id": "Directory_e1", "activityDisplayName": _ACTIVITY, "activityDateTime": time, "result": result,
            "targetResources": [{"id": policy_id, "modifiedProperties": [prop]}],
        }],
    }


def _ca_findings(snapshot: dict) -> list[dict]:
    return [row for row in build_findings([], normalized_snapshot=snapshot, now=NOW)
            if row["rule_id"] == "breach.ca_exclusion_recent"]


@pytest.mark.parametrize("field", ["excludeUsers", "excludeGroups", "excludeRoles"])
def test_ca_audit_diff_promotes_each_added_principal_type(field: str) -> None:
    policy = _policy(_POLICY, _RECENT)
    policy["conditions"]["users"][field] = [_EXCLUDED]
    audit = _audit(_diff({field: []}, {field: [_EXCLUDED.upper()]}), policy_id=_POLICY.upper())
    row, = _ca_findings(_ca_snapshot([policy], audit=audit))
    assert row["id"] == "breach:ca_exclusion_recent:00000000-0000-0000-0000-0000000000a1"
    assert row["severity"] == row["risk_rating"] == "high"
    assert "audit event" in row["description"]
    assert {(ref["artifact_path"], ref["record_key"]) for ref in row["evidence_refs"]} == {
        ("normalized/breach_audit_events.json", "breach_audit_event:Directory_e1"),
        ("normalized/conditional_access_graph.json", "conditional_access_policy:00000000-0000-0000-0000-0000000000a1"),
    }


_GUESTS = {"guestOrExternalUserTypes": "internalGuest,b2bCollaborationGuest", "externalTenants": None}


@pytest.mark.parametrize(("old", "new", "severity"), [
    ({"excludeUsers": []}, {"excludeUsers": [], "excludeGuestsOrExternalUsers": _GUESTS}, "high"),
    ({"excludeUsers": [], "excludeGuestsOrExternalUsers": None},
     {"excludeUsers": [], "excludeGuestsOrExternalUsers": _GUESTS}, "high"),
    # Every guest was excluded before, so the named types add nobody.
    ({"excludeUsers": ["GuestsOrExternalUsers"]}, {"excludeUsers": [], "excludeGuestsOrExternalUsers": _GUESTS}, "medium"),
    ({"excludeUsers": [], "excludeGuestsOrExternalUsers": _GUESTS},
     {"excludeUsers": [], "excludeGuestsOrExternalUsers": _GUESTS}, "medium"),
    ({"excludeUsers": []},
     {"excludeUsers": [], "excludeGuestsOrExternalUsers": {"guestOrExternalUserTypes": "not a type"}}, "medium"),
])
def test_ca_audit_diff_promotes_an_added_guest_scope(old: dict, new: dict, severity: str) -> None:
    policy = _policy(_POLICY, _RECENT)
    policy["conditions"]["users"]["excludeGuestsOrExternalUsers"] = _GUESTS
    audit = _audit(_diff(old, new))
    row, = _ca_findings(_ca_snapshot([policy], audit=audit))
    assert row["severity"] == severity
    # A stored row keeps its answer when it is read again.
    stored = {**audit, "value": [minimise_ca_audit_row(event) for event in audit["value"]]}
    assert [minimise_ca_audit_row(event) for event in stored["value"]] == stored["value"]
    row, = _ca_findings(_ca_snapshot([policy], audit=stored))
    assert row["severity"] == severity


def test_a_policy_never_edited_is_judged_on_its_creation() -> None:
    created = {**_policy("p1", "", exclude=["user-1"]), "modifiedDateTime": None, "createdDateTime": _RECENT}
    snapshot = _ca_snapshot([created])
    row, = _ca_findings(snapshot)
    assert row["title"] == "Conditional Access policy created recently excludes a non-emergency principal"
    assert row["returned_value"] == {"created": _RECENT, "excluded": ["user-1"]}
    assert conditional_access.gaps(snapshot) == {}
    old = _ca_snapshot([{**created, "createdDateTime": "2024-01-01T00:00:00Z"}])
    assert _ca_findings(old) == [] and conditional_access.gaps(old) == {}


@pytest.mark.parametrize(("members", "raised"), [
    (["bg-1", "bg-2"], False), (["bg-1", "bg-2", "user-1"], True), ([], True), (None, True),
])
def test_a_group_of_listed_emergency_accounts_only_is_no_ordinary_exclusion(members: list[str] | None, raised: bool) -> None:
    policy = _policy("p1", _RECENT)
    policy["conditions"]["users"]["excludeGroups"] = ["group-1"]
    reads = [] if members is None else [{"groupId": "group-1", "members": [{"id": member} for member in members]}]
    snapshot = build_normalized_snapshot(
        tenant_name="acme", run_id="r", break_glass_accounts=["bg-1@acme.example", "bg-2@acme.example"],
        collector_payloads={
            "conditional_access": {"conditionalAccessPolicies": {"value": [policy]}},
            "identity": {
                "users": {"value": [{"id": name, "userPrincipalName": f"{name}@acme.example"} for name in ("bg-1", "bg-2", "user-1")]},
                "groups": {"value": [{"id": "group-1", "displayName": "Exclusions"}]},
                "roleAssignableGroupMembers": {"value": reads},
            },
        })
    assert bool(_ca_findings(snapshot)) is raised


@pytest.mark.parametrize("activity", ["Update application", "Update service principal"])
@pytest.mark.parametrize("outcome", ["truncated", "failed"])
def test_ca_audit_diff_stays_high_when_federated_credential_stream_is_incomplete(activity: str, outcome: str) -> None:
    policy = _policy(_POLICY, _RECENT, exclude=[_EXCLUDED])
    audit = _audit(_diff({"excludeUsers": []}, {"excludeUsers": [_EXCLUDED]}))
    if outcome == "truncated":
        audit["activities"].append({"activity": activity, "status": "ok", "item_count": 5000, "collection_truncated": True})
        audit.update(collection_truncated=True, truncation_reason="operator_limit")
    else:
        audit["activities"].append({"activity": activity, "status": "failed", "item_count": 0, "error_class": "throttled"})
        audit["error_class"] = "incomplete_evidence"
    row, = _ca_findings(_ca_snapshot([policy], audit=audit))
    assert row["severity"] == "high"
    assert {ref["artifact_path"] for ref in row["evidence_refs"]} == {
        "normalized/conditional_access_graph.json", "normalized/breach_audit_events.json",
    }


@pytest.mark.parametrize("case", [
    "no audit", "no CA stream", "partial CA stream", "truncated CA stream", "short retention", "short bounds",
    "stale bounds", "out of window", "future", "failed event", "different policy", "different principal",
    "retained exclusion", "bad JSON", "old null", "no old list", "new wrong type", "old wrong type",
    "other exclusion unreadable", "break glass", "cross-target diff",
])
def test_ca_audit_diff_keeps_medium_without_positive_evidence(case: str) -> None:
    prop = _diff({"excludeUsers": []}, {"excludeUsers": [_EXCLUDED]})
    audit = _audit(prop)
    event = audit["value"][0]
    policy = _policy(_POLICY, _RECENT, exclude=[_EXCLUDED, _OTHER])
    break_glass = None
    if case == "no audit":
        audit = None
    elif case == "no CA stream":
        audit["activities"] = []
    elif case == "partial CA stream":
        audit["activities"][0]["status"] = "partial"
    elif case == "truncated CA stream":
        audit["activities"][0]["collection_truncated"] = True
    elif case == "short retention":
        audit["retention_days"] = 7
    elif case == "short bounds":
        audit["covered_start"] = "2026-11-10T00:00:00Z"
    elif case == "stale bounds":
        audit["window_end"] = "2026-11-28T00:00:00Z"
    elif case == "out of window":
        event["activityDateTime"] = "2026-10-29T23:59:59Z"
    elif case == "future":
        event["activityDateTime"] = "2026-11-29T00:00:01Z"
    elif case == "failed event":
        event["result"] = "failure"
    elif case == "different policy":
        event["targetResources"][0]["id"] = _OTHER_POLICY
    elif case == "different principal":
        policy["conditions"]["users"]["excludeUsers"] = [_OTHER]
    elif case == "retained exclusion":
        prop["oldValue"] = prop["newValue"]
    elif case == "bad JSON":
        prop["oldValue"] = "bad JSON"
    elif case == "old null":
        prop["oldValue"] = "null"
    elif case == "no old list":
        prop.update(_diff({}, {"excludeUsers": [_EXCLUDED]}))
    elif case == "new wrong type":
        prop.update(_diff({"excludeUsers": []}, {"excludeUsers": "new value"}))
    elif case == "old wrong type":
        prop.update(_diff({"excludeUsers": None}, {"excludeUsers": [_EXCLUDED]}))
    elif case == "other exclusion unreadable":
        prop.update(_diff({"excludeUsers": [], "excludeGroups": [123]}, {"excludeUsers": [_EXCLUDED], "excludeGroups": []}))
    elif case == "break glass":
        break_glass = _EXCLUDED
    elif case == "cross-target diff":
        event["targetResources"] = [
            {"id": _OTHER_POLICY, "modifiedProperties": [prop]},
            {"id": _POLICY, "modifiedProperties": [_diff({"excludeUsers": [_EXCLUDED]}, {"excludeUsers": [_EXCLUDED]})]},
        ]
    row, = _ca_findings(_ca_snapshot([policy], break_glass, audit=audit))
    assert row["severity"] == "medium"
    assert row["title"] == "Conditional Access policy edited recently excludes a non-emergency principal"
    assert [ref["artifact_path"] for ref in row["evidence_refs"]] == ["normalized/conditional_access_graph.json"]
