"""Breach sweep B3: inbox-rule and Conditional Access rules."""
from __future__ import annotations

from datetime import UTC, datetime

from azure_tenant_audit import breach
from azure_tenant_audit.breach import conditional_access, mail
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


def _ca_snapshot(policies: list[dict[str, object]], break_glass: str | None = None) -> dict:
    payloads = {"conditional_access": {"conditionalAccessPolicies": {"value": policies}}}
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
