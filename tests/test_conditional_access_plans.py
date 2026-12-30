"""Conditional Access policy plans (Graph beta): read, never judged, and never a reason for an untrue answer.

Microsoft Entra applies the enabled rules of a plan beside the policies. A rule only adds requirements, so a positive
answer from the policies stays. A negative one, and a clear break-glass check, need to know that no rule is enabled.
All tenants here are synthetic.
"""
from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path
from typing import Any

import pytest
from graph_fakes import FakeGraph, load, rule_statuses, run_collectors
from test_break_glass import BG1
from test_break_glass import _payloads as _emergency_payloads
from test_break_glass import _policy as _emergency_policy

from auditex import gate
from auditex.cli import main as product_main
from auditex.compare import build_finding_delta, compare_runs, diff_two_runs
from auditex.gate import gate_drift, gate_findings
from auditex.rule_assessment import assess_run
from azure_tenant_audit import offline_replay
from azure_tenant_audit.baselines import build_baseline_alignment, rule_inputs_gap
from azure_tenant_audit.cli import run_offline
from azure_tenant_audit.collection_gaps import sample_only, section_gap_records
from azure_tenant_audit.collectors.conditional_access import (
    PLAN_FANOUT_LIMIT,
    ConditionalAccessCollector,
)
from azure_tenant_audit.conditional_access_plans import (
    NOT_OFFERED_REASON,
    PLAN_RULES,
    PLANS,
    PolicyPlans,
    plans_not_offered,
    read_policy_plans,
    withheld_rules,
)
from azure_tenant_audit.detection_coverage import build_detection_signals
from azure_tenant_audit.findings import build_findings
from azure_tenant_audit.graph import GraphError
from azure_tenant_audit.normalize import build_normalized_snapshot
from azure_tenant_audit.probe import _capability_row_from_coverage
from azure_tenant_audit.scuba_assessment import value_rule_verdict
from azure_tenant_audit.value_rules import assess
from azure_tenant_audit.value_rules.catalogue import catalogue

ROOT = Path(__file__).resolve().parents[1]
PLANS_URL = "https://graph.microsoft.com/beta/identity/conditionalAccess/plans"
PLAN_1 = "0d3e1a7f-0000-4000-8000-000000000001"
PLAN_2 = "0d3e1a7f-0000-4000-8000-000000000002"
GLOBAL_ADMIN = "62e90394-69f5-4237-9190-012177145e10"
BREAK_GLASS = "0d3e1a7f-0000-4000-8000-0000000000b1"
NO_SEGMENT = "Resource not found for the segment 'plans'."
BREAK_GLASS_RULES = ("ca.break_glass_exclusion_missing", "ca.break_glass_exclusion_unverified")


def _rules_url(plan_id: str) -> str:
    return f"{PLANS_URL}/{plan_id}/rules"


def _rule(rule_id: str, state: Any = "disabled", **extra: Any) -> dict[str, Any]:
    return {"id": rule_id, "state": state, **extra}


def _plans(*plans: tuple[str, list[dict[str, Any]]], section: dict[str, Any] | None = None) -> dict[str, Any]:
    """The two raw sections for a run that read every plan and its rules."""
    return {
        PLANS: {"value": [{"id": plan, "displayName": f"Plan {plan[-1]}"} for plan, _rules in plans], **(section or {})},
        PLAN_RULES: {"value": [{"planId": plan, "rules": rules} for plan, rules in plans]},
    }


ENABLED = _plans((PLAN_1, [_rule("r1"), _rule("r2", "enabled")]))
CLEAR = _plans((PLAN_1, [_rule("r1"), _rule("r2", "enabledForReportingButNotEnforced")]))
EMPTY: dict[str, Any] = {PLANS: {"value": []}}
NOT_OFFERED: dict[str, Any] = {PLANS: {"value": [], "status": "skipped", "reason": NOT_OFFERED_REASON}}
OLD_RUN: dict[str, Any] = {}


def _failed(error_class: str) -> dict[str, Any]:
    return {PLANS: {"error": "x", "error_class": error_class, "result_limit": None, "collection_truncated": False}}


# Every reading that withholds a negative answer: (raw sections, the state).
WITHHOLDING = [
    pytest.param(ENABLED, "enabled_rule", id="enabled"),
    pytest.param(_plans((PLAN_1, [{"id": "r1"}])), "rule_state_unknown", id="state-missing"),
    pytest.param(_plans((PLAN_1, [_rule("r1", None)])), "rule_state_unknown", id="state-null"),
    pytest.param(_plans((PLAN_1, [_rule("r1", "unknownFutureValue")])), "rule_state_unknown", id="state-unknown"),
    pytest.param(_plans((PLAN_1, [_rule("r1", "Disabled")])), "rule_state_unknown", id="state-other-spelling"),
    pytest.param(_plans((PLAN_1, [_rule("r1")]), section={"collection_truncated": True, "truncation_reason": "operator_limit"}),
                 "truncated", id="list-cut"),
    pytest.param(_plans((PLAN_1, [_rule("r1")]), section={"bounded_sample": True}), "truncated", id="list-sampled"),
    pytest.param(_failed("insufficient_permissions"), "not_read", id="refused"),
    pytest.param(_failed("graph_http_429"), "not_read", id="throttled"),
    pytest.param(_failed("graph_transient"), "not_read", id="timed-out"),
    pytest.param(_failed("resource_not_found"), "not_read", id="other-404"),
    pytest.param(_failed("incomplete_evidence"), "not_read", id="malformed-answer"),
    pytest.param({PLANS: None}, "not_read", id="section-null"),
    pytest.param({PLANS: {"value": "x"}}, "not_read", id="value-not-a-list"),
    pytest.param({PLANS: {}}, "not_read", id="no-value"),
    pytest.param({PLANS: {"value": [{"displayName": "no id"}]}, PLAN_RULES: {"value": []}}, "not_read", id="plan-without-id"),
    pytest.param({PLANS: {"value": [{"id": PLAN_1}]}}, "not_read", id="rules-never-read"),
    pytest.param({PLANS: {"value": [{"id": PLAN_1}]}, PLAN_RULES: {"value": [{"planId": PLAN_1, "rules": None}]}},
                 "not_read", id="rules-not-a-list"),
    pytest.param({PLANS: {"value": [{"id": PLAN_1}]},
                  PLAN_RULES: {"value": [{"planId": PLAN_1, "rules": [], "error_class": "insufficient_permissions"}]}},
                 "not_read", id="rules-refused"),
    pytest.param({PLANS: {"value": [{"id": PLAN_1}]},
                  PLAN_RULES: {"value": [{"planId": PLAN_1, "rules": [_rule("r1")], "collection_truncated": True}]}},
                 "truncated", id="rules-cut"),
    pytest.param({PLAN_RULES: {"value": []}}, "not_read", id="rules-without-a-plan-list"),
    pytest.param({PLANS: {"value": []}, PLAN_RULES: {"value": [{"rules": [_rule("r1", "enabled")]}]}},
                 "not_read", id="rules-of-no-plan"),
    pytest.param({PLANS: {"value": []}, PLAN_RULES: {"error": "x", "error_class": "graph_transient"}},
                 "not_read", id="empty-list-and-failed-rules"),
    pytest.param({PLANS: {"value": [{"id": PLAN_1}], "status": "skipped", "reason": NOT_OFFERED_REASON}},
                 "not_read", id="not-offered-with-a-plan"),
]


# ---- the reading ------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(("payload", "state"), WITHHOLDING)
def test_a_reading_that_does_not_prove_no_enabled_rule_withholds(payload: dict[str, Any], state: str) -> None:
    reading = read_policy_plans(payload)

    assert reading.state == state
    assert reading.withholds_negative and reading.withholds_clear
    assert reading.reason == f"policy_plans_{state}"


@pytest.mark.parametrize(("payload", "state"), [(CLEAR, "no_enabled_rule"), (EMPTY, "no_enabled_rule"),
                                                (NOT_OFFERED, "not_offered"),
                                                (_plans((PLAN_1, []), (PLAN_2, [])), "no_enabled_rule")])
def test_a_list_read_in_full_without_an_enabled_rule_changes_nothing(payload: dict[str, Any], state: str) -> None:
    reading = read_policy_plans(payload)

    assert reading.state == state and not reading.withholds_negative and not reading.withholds_clear


@pytest.mark.parametrize("payload", [None, {}, {"conditionalAccessPolicies": {"value": []}}])
def test_a_run_from_before_the_read_keeps_its_negative_answers_and_proves_nothing_clear(payload: Any) -> None:
    reading = read_policy_plans(payload)

    assert reading == PolicyPlans()
    assert reading.state == "not_collected" and not reading.withholds_negative and reading.withholds_clear


def test_an_enabled_rule_found_before_a_failed_read_is_the_stronger_reason() -> None:
    payload = deepcopy(ENABLED)
    payload[PLANS].update({"error": "x", "error_class": "graph_transient", "collection_truncated": True})

    assert read_policy_plans(payload).state == "enabled_rule"


def test_the_view_names_the_plans_and_counts_their_enabled_rules() -> None:
    payload = _plans((PLAN_1, [_rule("a", "enabled"), _rule("b", "enabled")]), (PLAN_2, [_rule("c")]))

    assert read_policy_plans(payload).view() == {
        "state": "enabled_rule", "plan_count": 2, "enabled_rule_count": 2,
        "affected_plans": [{"id": PLAN_1, "display_name": "Plan 1", "enabled_rule_count": 2}],
    }
    assert read_policy_plans({}).view() == {"state": "not_collected"}
    refused = read_policy_plans(_failed("insufficient_permissions")).view()
    assert refused == {"state": "not_read", "error_class": "insufficient_permissions"}


@pytest.mark.parametrize(("error_class", "error", "expected"), [
    ("bad_request", NO_SEGMENT, True),
    ("resource_not_found", NO_SEGMENT, True),
    ("bad_request", "resource not found for the segment 'plans'", True),
    # Anything else that is a 400 or a 404 is a failed read, not proof that the tenant has no plans.
    ("resource_not_found", "Resource not found.", False),
    ("resource_not_found", "", False),
    ("resource_not_found", None, False),
    ("bad_request", "Resource not found for the segment 'conditionalAccess'.", False),
    ("bad_request", "Resource not found for the segment 'rules'.", False),
    ("bad_request", "Query option 'Top' is not allowed.", False),
    ("bad_request", f"Proxy: {NO_SEGMENT} Try later.", False),
    ("insufficient_permissions", NO_SEGMENT, False),
    ("graph_transient", NO_SEGMENT, False),
    ("graph_http_410", NO_SEGMENT, False),
    ("license_required", NO_SEGMENT, False),
])
def test_only_the_missing_segment_answer_means_not_offered(error_class: str, error: str | None, expected: bool) -> None:
    assert plans_not_offered({"status": "failed", "error_class": error_class, "error": error}) is expected


# ---- the collector ----------------------------------------------------------------------------------------------


class PlanGraph:
    """A Graph client for the collector: every base read is an empty success, the plan reads are scripted."""

    def __init__(self, answers: dict[str, Any] | None = None) -> None:
        self.answers = answers or {}
        self.requests: list[tuple[str, dict[str, Any]]] = []

    def iter_pages(self, path: str, params: dict[str, Any] | None = None):
        self.requests.append((path, dict(params or {})))
        answer = self.answers.get(path, [])
        if isinstance(answer, Exception):
            raise answer
        yield answer if isinstance(answer, dict) else {"value": answer}

    def iter_items(self, path: str, params: dict[str, Any] | None = None, *, result_limit: int | None = None):
        for page in self.iter_pages(path, params):
            if not isinstance(page.get("value"), list):
                raise GraphError(f"Non-list page payload from {path}", request=path, error_code="IncompleteEvidence")
            yield from page["value"][:result_limit]

    def get_json(self, path: str, params: dict[str, Any] | None = None, full_url: bool = False) -> dict[str, Any]:
        self.requests.append((path, dict(params or {})))
        return {"id": "defaults", "isEnabled": False}

    def plan_requests(self) -> list[tuple[str, dict[str, Any]]]:
        return [item for item in self.requests if item[0].startswith(PLANS_URL)]


def _collect(client: PlanGraph, **context: Any) -> Any:
    return ConditionalAccessCollector().run({"client": client, "audit_logger": None, **context})


def _row(result: Any, name: str) -> dict[str, Any]:
    row, = [item for item in result.coverage if item["name"] == name]
    return row


def test_the_collector_reads_the_plans_and_the_rules_of_each_with_gets_on_beta() -> None:
    client = PlanGraph({
        PLANS_URL: [{"id": PLAN_1, "displayName": "Baseline", "description": "free text"}, {"id": PLAN_2, "displayName": "Admins"}],
        _rules_url(PLAN_1): [_rule("r1", "enabled", displayName="Require MFA", conditions={"users": {"includeUsers": ["u1"]}})],
        _rules_url(PLAN_2): [],
    })
    result = _collect(client)

    # No $top: the sibling Conditional Access lists reject it, and a refused option would read as an unread list.
    assert client.plan_requests() == [(PLANS_URL, {}), (_rules_url(PLAN_1), {}), (_rules_url(PLAN_2), {})]
    # Only what the reading needs is kept of a plan and a rule.
    assert result.payload[PLANS]["value"] == [{"id": PLAN_1, "displayName": "Baseline"}, {"id": PLAN_2, "displayName": "Admins"}]
    assert result.payload[PLAN_RULES]["value"] == [
        {"planId": PLAN_1, "rules": [{"id": "r1", "state": "enabled"}]}, {"planId": PLAN_2, "rules": []}]
    assert result.status == "ok" and result.message == ""
    plans, rules = _row(result, PLANS), _row(result, PLAN_RULES)
    assert (plans["api_version"], plans["status"], plans["item_count"]) == ("beta", "ok", 2)
    assert (rules["api_version"], rules["status"], rules["item_count"]) == ("beta", "ok", 1)
    assert rules["endpoint"] == _rules_url("{id}")
    assert read_policy_plans(result.payload).state == "enabled_rule"


def test_a_tenant_without_plans_costs_one_request_and_reads_clear() -> None:
    client = PlanGraph({PLANS_URL: []})
    result = _collect(client)

    assert client.plan_requests() == [(PLANS_URL, {})]
    assert result.status == "ok" and section_gap_records(result.coverage) == []
    assert read_policy_plans(result.payload).state == "no_enabled_rule"


@pytest.mark.parametrize("status", [400, 404])
def test_an_endpoint_that_the_tenant_is_not_offered_is_recorded_as_that_and_is_no_gap(status: int) -> None:
    client = PlanGraph({PLANS_URL: GraphError(NO_SEGMENT, status=status, request=PLANS_URL, error_code="BadRequest")})
    result = _collect(client)

    assert result.status == "ok" and result.message == ""
    row = _row(result, PLANS)
    assert (row["status"], row["reason"], row["section_scoped"], row["error_class"]) == ("skipped", NOT_OFFERED_REASON, True, None)
    assert section_gap_records(result.coverage) == []
    assert PLAN_RULES not in result.payload and "error" not in result.payload[PLANS]
    assert read_policy_plans(result.payload).state == "not_offered"


@pytest.mark.parametrize(("error", "error_class"), [
    (GraphError("Insufficient privileges.", status=403, error_code="Authorization_RequestDenied"), "insufficient_permissions"),
    (GraphError("Not found.", status=404, error_code="ResourceNotFound"), "resource_not_found"),
    (GraphError("Too many requests.", status=429), "graph_http_429"),
    (GraphError("Service unavailable.", status=503), "graph_transient"),
])
def test_a_failed_plan_read_is_a_section_gap_and_leaves_the_collector_ok(error: GraphError, error_class: str) -> None:
    result = _collect(PlanGraph({PLANS_URL: error}))

    assert result.status == "ok"
    gap, = section_gap_records(result.coverage)
    assert (gap["section"], gap["status"], gap["reason"], gap["error_classes"]) == (PLANS, "failed", "read_failed", [error_class])
    assert read_policy_plans(result.payload).state == "not_read"


@pytest.mark.parametrize("answer", [{"value": "x"}, {"value": [None]}, {"value": ["x"]}, {"value": [{"displayName": "no id"}]}])
def test_a_malformed_plan_list_is_never_an_empty_one(answer: dict[str, Any]) -> None:
    result = _collect(PlanGraph({PLANS_URL: answer}))

    assert result.status == "ok"
    assert read_policy_plans(result.payload).state == "not_read"
    assert [gap["section"] for gap in section_gap_records(result.coverage)] == [PLANS]


def test_one_refused_rule_list_is_a_gap_of_its_section_and_the_other_plan_is_still_read() -> None:
    client = PlanGraph({
        PLANS_URL: [{"id": PLAN_1}, {"id": PLAN_2}],
        _rules_url(PLAN_1): GraphError("Insufficient privileges.", status=403),
        _rules_url(PLAN_2): [_rule("r1")],
    })
    result = _collect(client)

    assert result.status == "ok"
    row = _row(result, PLAN_RULES)
    assert (row["status"], row["error_class"], row["section_scoped"]) == ("partial", "insufficient_permissions", True)
    assert read_policy_plans(result.payload).state == "not_read"
    client.answers[_rules_url(PLAN_2)] = [_rule("r1", "enabled")]
    assert read_policy_plans(_collect(client).payload).state == "enabled_rule"


@pytest.mark.parametrize(("rules", "state"), [
    ([None], "not_read"), (["x"], "not_read"), ([{}], "rule_state_unknown"), ([_rule("r1", 7)], "rule_state_unknown"),
])
def test_a_malformed_rule_never_reads_as_a_disabled_one(rules: list[Any], state: str) -> None:
    result = _collect(PlanGraph({PLANS_URL: [{"id": PLAN_1}], _rules_url(PLAN_1): rules}))

    plans = read_policy_plans(result.payload)
    assert plans.state == state and plans.reason == f"policy_plans_{state}"
    assert plans.withholds_negative and plans.enabled_rule_count == 0
    assert plans.affected_plans == ((PLAN_1, None, 0),)
    section = result.payload[PLAN_RULES]
    coverage = _row(result, PLAN_RULES)
    assert result.status == "ok" and coverage["section_scoped"] is True
    if state == "not_read":
        assert plans.error_class == section["error_class"] == coverage["error_class"] == "incomplete_evidence"
        assert section["status"] == coverage["status"] == "failed" and coverage["item_count"] == 0
        assert section["value"] == [{"planId": PLAN_1, "rules": [], "error_class": "incomplete_evidence"}]
    else:
        assert coverage["status"] == "ok" and plans.error_class is None
        assert section["value"] == [{"planId": PLAN_1, "rules": rules}]


def test_the_row_limit_of_the_operator_cuts_the_lists_and_says_so() -> None:
    client = PlanGraph({
        PLANS_URL: [{"id": PLAN_1}, {"id": PLAN_2}],
        _rules_url(PLAN_1): [_rule("a"), _rule("b", "enabled")], _rules_url(PLAN_2): [],
    })
    result = _collect(client, top=1)

    assert result.status == "ok" and _rules_url(PLAN_2) not in {path for path, _ in client.requests}
    assert {(gap["section"], gap["reason"]) for gap in section_gap_records(result.coverage)} == {
        (PLANS, "operator_limit"), (PLAN_RULES, "operator_limit")}
    assert read_policy_plans(result.payload).state == "truncated"


def test_more_plans_than_the_bound_are_a_fan_out_gap() -> None:
    plans = [{"id": f"{index:08d}-0000-4000-8000-000000000000"} for index in range(PLAN_FANOUT_LIMIT + 1)]
    client = PlanGraph({PLANS_URL: plans})
    result = _collect(client)

    assert len(client.plan_requests()) == PLAN_FANOUT_LIMIT + 1, "one list and the rules of the first plans"
    gap, = section_gap_records(result.coverage)
    assert (gap["section"], gap["reason"], gap["fanout_total"]) == (PLAN_RULES, "fanout_limit", PLAN_FANOUT_LIMIT + 1)
    assert result.status == "ok" and read_policy_plans(result.payload).state == "truncated"


def test_an_access_check_reads_the_rules_of_one_plan_only() -> None:
    plans = [{"id": f"{index:08d}-0000-4000-8000-000000000000"} for index in range(20)]
    client = PlanGraph({PLANS_URL: plans})
    with sample_only():
        result = _collect(client, top=5)

    assert len(client.plan_requests()) == 2
    assert result.status == "ok" and section_gap_records(result.coverage) == [], "a sample is not a gap"
    assert read_policy_plans(result.payload).withholds_negative, "a sample proves nothing about the other plans"


# ---- the verdicts and the baseline -------------------------------------------------------------------------------


def _policy(policy_id: str = "ca-1", **changes: Any) -> dict[str, Any]:
    return {
        "id": policy_id, "displayName": f"Policy {policy_id}", "state": "enabled",
        "conditions": {
            "applications": {"includeApplications": ["All"], "excludeApplications": [], "includeUserActions": []},
            "users": {"includeUsers": ["All"], "excludeUsers": [], "includeGroups": [], "excludeGroups": [], "includeRoles": [], "excludeRoles": [],
                      "includeGuestsOrExternalUsers": None, "excludeGuestsOrExternalUsers": None},
            "clientAppTypes": ["all"], "signInRiskLevels": [], "userRiskLevels": [], "agentIdRiskLevels": None, "authenticationFlows": None,
            "clientApplications": None,
        },
        "grantControls": {"operator": "OR", "builtInControls": ["mfa"], "authenticationStrength": None},
        **changes,
    }


def _block_legacy() -> dict[str, Any]:
    policy = _policy("ca-legacy", grantControls={"operator": "OR", "builtInControls": ["block"], "authenticationStrength": None})
    policy["conditions"]["clientAppTypes"] = ["exchangeActiveSync", "other"]
    return policy


def _phishing_resistant() -> dict[str, Any]:
    return _policy(grantControls={"authenticationStrength": {"id": "00000000-0000-0000-0000-000000000004"}})


def _excluding(user: str) -> dict[str, Any]:
    policy = _policy()
    policy["conditions"]["users"]["excludeUsers"] = [user]
    return policy


def _payloads(plans: dict[str, Any], *policies: dict[str, Any], defaults: bool = False) -> dict[str, Any]:
    return {
        "identity": {
            "users": {"value": [
                {"id": BREAK_GLASS, "displayName": "Break Glass", "userPrincipalName": "bg@example.com", "userType": "Member"},
                {"id": "u-admin", "displayName": "Admin", "userPrincipalName": "admin@example.com", "userType": "Member"},
            ]},
            "groups": {"value": []},
            "servicePrincipals": {"value": []},
            "roleDefinitions": {"value": [{"id": GLOBAL_ADMIN, "displayName": "Global Administrator", "templateId": GLOBAL_ADMIN}]},
            "roleAssignments": {"value": [
                {"id": "ra-1", "roleDefinitionId": GLOBAL_ADMIN, "principalId": "u-admin", "directoryScopeId": "/"}]},
            "roleAssignableGroupMembers": {"value": [], "fanout": {"fanout_complete": True}},
        },
        "identity_governance": {"roleAssignmentSchedules": {"value": []}, "roleEligibilitySchedules": {"value": []}},
        "conditional_access": {
            "conditionalAccessPolicies": {"value": list(policies)},
            "identitySecurityDefaultsEnforcementPolicy": {"id": "defaults", "isEnabled": defaults},
            "namedLocations": {"value": []},
            "authenticationStrengthPolicies": {"value": []},
            "authenticationContextClassReferences": {"value": []},
            **deepcopy(plans),
        },
    }


def _snapshot(plans: dict[str, Any], *policies: dict[str, Any], accounts: list[str] | None = None, **options: Any) -> dict[str, Any]:
    return build_normalized_snapshot(
        tenant_name="acme", run_id="run-1", collector_payloads=_payloads(plans, *policies, **options), break_glass_accounts=accounts)


def _verdicts(snapshot: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {row["control"]: row for row in snapshot["identity_control_verdicts"]["records"]}


def _rules_of(snapshot: dict[str, Any]) -> set[str]:
    return {row["rule_id"] for row in build_findings([], normalized_snapshot=snapshot)}


NEGATIVE_RULES = {"ca.mfa_not_enforced", "ca.admin_mfa_not_enforced", "ca.legacy_auth_not_blocked", "detection.no_risk_based_policies"}


@pytest.mark.parametrize(("plans", "state"), WITHHOLDING)
def test_a_negative_verdict_is_unknown_with_its_own_reason(plans: dict[str, Any], state: str) -> None:
    snapshot = _snapshot(plans)

    for control, record in _verdicts(snapshot).items():
        assert record["verdict"] == "unknown", control
        assert record["reasons"] == [f"policy_plans_{state}"], control
        assert not record.get("basis") and "policy plan" in record["basis_summary"], control
        assert record["policy_plans"]["state"] == state
    assert _verdicts(snapshot)["effective_mfa"]["policies_only_verdict"] == "not_enforced"
    assert _verdicts(snapshot)["legacy_authentication_block"]["policies_only_verdict"] == "not_blocked"
    raised = _rules_of(snapshot)
    assert not raised & NEGATIVE_RULES and "ca.enforcement_unverified" in raised
    for rule in NEGATIVE_RULES - {"detection.no_risk_based_policies"}:
        assert rule_inputs_gap(rule, snapshot) == f"policy_plans_{state}", rule
    assert rule_inputs_gap("detection.no_risk_based_policies", snapshot).startswith("signal_unknown:policy_plans_")


@pytest.mark.parametrize("plans", [CLEAR, EMPTY, NOT_OFFERED, OLD_RUN])
def test_a_negative_verdict_stays_without_an_enabled_rule(plans: dict[str, Any]) -> None:
    snapshot = _snapshot(plans)
    verdicts = _verdicts(snapshot)

    cis_v8 = "unknown" if plans == OLD_RUN else "not_enforced"
    assert {name: row["verdict"] for name, row in verdicts.items()} == {
        "cis_v8_mfa_strength": cis_v8, "cis_v8_phishing_resistant_mfa": cis_v8,
        "effective_mfa": "not_enforced", "administrator_mfa": "not_enforced", "legacy_authentication_block": "not_blocked"}
    assert not any("policies_only_verdict" in row for row in verdicts.values())
    raised = _rules_of(snapshot)
    assert NEGATIVE_RULES <= raised and "ca.enforcement_unverified" not in raised


def test_an_old_run_says_that_the_plans_were_not_read_and_a_new_one_does_not() -> None:
    old, new = (_verdicts(_snapshot(plans))["effective_mfa"] for plans in (OLD_RUN, EMPTY))

    assert any("policy plans" in text and "did not read" in text for text in old["limitations"])
    assert not any("policy plans" in text for text in new["limitations"])
    assert (old["policy_plans"], new["policy_plans"]["state"]) == ({"state": "not_collected"}, "no_enabled_rule")


@pytest.mark.parametrize("plans", [ENABLED, _failed("insufficient_permissions"), CLEAR, NOT_OFFERED, OLD_RUN])
def test_a_positive_verdict_stays_whatever_the_plans_hold(plans: dict[str, Any]) -> None:
    risk = _policy("ca-risk")
    risk["conditions"]["signInRiskLevels"] = ["high"]
    snapshot = _snapshot(plans, _phishing_resistant(), _block_legacy(), risk)

    assert {name: row["verdict"] for name, row in _verdicts(snapshot).items()} == {
        "cis_v8_mfa_strength": "enforced", "cis_v8_phishing_resistant_mfa": "enforced",
        "effective_mfa": "enforced", "administrator_mfa": "enforced", "legacy_authentication_block": "blocked"}
    assert not _rules_of(snapshot) & NEGATIVE_RULES
    for rule in ("ca.mfa_not_enforced", "ca.admin_mfa_not_enforced", "ca.legacy_auth_not_blocked", "ca.mfa_split_across_policies",
                 "detection.no_risk_based_policies"):
        assert rule_inputs_gap(rule, snapshot) is None, rule


def test_security_defaults_stay_a_positive_answer() -> None:
    verdicts = _verdicts(_snapshot(ENABLED, defaults=True))

    assert {name: row["verdict"] for name, row in verdicts.items()} == {
        "cis_v8_mfa_strength": "unknown", "cis_v8_phishing_resistant_mfa": "unknown",
        "effective_mfa": "enforced", "administrator_mfa": "enforced", "legacy_authentication_block": "blocked"}


def test_a_verdict_with_exclusions_is_negative_too() -> None:
    """A plan rule can require MFA of the people the policy leaves out."""
    legacy = _block_legacy()
    legacy["conditions"]["users"]["excludeUsers"] = ["u-admin"]
    policies = (_excluding("u-other"), legacy)

    plain, withheld = (_verdicts(_snapshot(plans, *policies)) for plans in (EMPTY, ENABLED))

    assert (plain["effective_mfa"]["verdict"], plain["legacy_authentication_block"]["verdict"]) == (
        "enforced_with_exclusions", "blocked_with_exclusions")
    assert (withheld["effective_mfa"]["verdict"], withheld["legacy_authentication_block"]["verdict"]) == ("unknown", "unknown")
    assert withheld["effective_mfa"]["policies_only_verdict"] == "enforced_with_exclusions"
    assert withheld["effective_mfa"]["single_policy_verdict"] == "unknown"


def test_an_answer_unknown_for_another_reason_keeps_that_reason() -> None:
    payloads = _payloads(ENABLED)
    payloads["conditional_access"]["conditionalAccessPolicies"] = {"error": "x", "error_class": "insufficient_permissions"}
    snapshot = build_normalized_snapshot(tenant_name="acme", run_id="r", collector_payloads=payloads)

    record = _verdicts(snapshot)["effective_mfa"]
    assert record["verdict"] == "unknown" and record["reasons"] == ["policy_collection_blocked"]
    assert "policies_only_verdict" not in record
    assert rule_inputs_gap("ca.mfa_not_enforced", snapshot) == "verdict_unknown:effective_mfa"


def test_the_narrower_administrator_readings_are_withheld_one_by_one() -> None:
    """MFA is enforced for administrators; the phishing-resistant question is negative from the policies alone."""
    plain, withheld = (_snapshot(plans, _policy()) for plans in (EMPTY, ENABLED))
    rule = "ca.admin_phishing_resistant_mfa_not_enforced"

    assert _verdicts(plain)["administrator_mfa"]["phishing_resistant_verdict"] == "not_enforced" and rule in _rules_of(plain)
    record = _verdicts(withheld)["administrator_mfa"]
    assert record["verdict"] == "enforced" and record["role_catalog_verdict"] == "enforced"
    assert record["phishing_resistant_verdict"] == record["phishing_resistant_role_catalog_verdict"] == "unknown"
    assert not record.get("phishing_resistant_role_catalog_uncovered_roles")
    assert record["undecided_reasons"]["phishing_resistant_verdict"] == ["policy_plans_enabled_rule"]
    assert rule not in _rules_of(withheld) and rule_inputs_gap(rule, withheld) == "policy_plans_enabled_rule"
    unverified = next(row for row in build_findings([], normalized_snapshot=withheld)
                      if row["id"] == "conditional_access:administrator_phishing_resistant_mfa:unverified")
    assert "policy plan" in unverified["description"] and "a policy the answer depends on" not in unverified["description"]
    assert unverified["returned_value"]["policy_plans"]["state"] == "enabled_rule"


def test_a_split_mfa_requirement_is_not_called_a_gap_when_one_plan_rule_may_hold_it() -> None:
    policies = (_excluding("u-1"), {**_excluding("u-2"), "id": "ca-2"})
    plain, withheld = (_snapshot(plans, *policies) for plans in (EMPTY, ENABLED))
    rule = "ca.mfa_split_across_policies"

    assert _verdicts(plain)["effective_mfa"]["single_policy_verdict"] == "enforced_with_exclusions" and rule in _rules_of(plain)
    assert _verdicts(withheld)["effective_mfa"]["verdict"] == "enforced"
    assert _verdicts(withheld)["effective_mfa"]["single_policy_verdict"] == "unknown"
    assert rule not in _rules_of(withheld) and rule_inputs_gap(rule, withheld) == "policy_plans_enabled_rule"


def test_the_finding_names_the_plans() -> None:
    finding = next(row for row in build_findings([], normalized_snapshot=_snapshot(ENABLED))
                   if row["id"] == "conditional_access:effective_mfa:unverified")

    assert "Plan 1" in finding["description"] and "policy plan" in finding["description"]
    assert finding["returned_value"]["reasons"] == ["policy_plans_enabled_rule"]
    assert finding["returned_value"]["policy_plans"]["affected_plans"] == [{"id": PLAN_1, "display_name": "Plan 1", "enabled_rule_count": 1}]


# ---- emergency access ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize(("plans", "reason"), [
    *(pytest.param(case.values[0], f"policy_plans_{case.values[1]}", id=case.id) for case in WITHHOLDING),
    pytest.param(OLD_RUN, "policy_plans_not_collected", id="old-run"),
    pytest.param(CLEAR, None, id="no-enabled-rule"), pytest.param(NOT_OFFERED, None, id="not-offered"),
])
@pytest.mark.parametrize("policies", [(_excluding(BREAK_GLASS),), ()], ids=["excluded", "no-policies"])
def test_the_break_glass_check_is_clear_only_when_no_plan_rule_can_lock_the_accounts_out(
    plans: dict[str, Any], reason: str | None, policies: tuple[dict[str, Any], ...]
) -> None:
    snapshot = _snapshot(plans, *policies, accounts=["bg@example.com"])

    assert not _rules_of(snapshot) & set(BREAK_GLASS_RULES)
    assert {rule_inputs_gap(rule, snapshot) for rule in BREAK_GLASS_RULES} == {reason}


@pytest.mark.parametrize("plans", [ENABLED, _failed("graph_transient"), OLD_RUN])
def test_a_break_glass_finding_stays(plans: dict[str, Any]) -> None:
    snapshot = _snapshot(plans, _policy(), accounts=["bg@example.com"])

    assert BREAK_GLASS_RULES[0] in _rules_of(snapshot)


def test_a_missing_account_stays_the_first_reason() -> None:
    snapshot = _snapshot(ENABLED, _policy(), accounts=["ghost@example.com"])

    assert rule_inputs_gap(BREAK_GLASS_RULES[0], snapshot) == "break_glass_accounts_unresolved"


# ---- the detection signal ---------------------------------------------------------------------------------------


@pytest.mark.parametrize(("plans", "expected"), [
    (ENABLED, ("unknown", "policy_plans_enabled_rule")), (_failed("graph_transient"), ("unknown", "policy_plans_not_read")),
    (CLEAR, ("off", "no_enabled_risk_policies")), (NOT_OFFERED, ("off", "no_enabled_risk_policies")),
    (OLD_RUN, ("off", "no_enabled_risk_policies")),
])
def test_the_risk_policy_signal_is_off_only_when_no_plan_rule_is_enabled(plans: dict[str, Any], expected: tuple[str, str]) -> None:
    rows = {row["name"]: row for row in build_detection_signals(_payloads(plans))}

    assert (rows["risk_based_conditional_access"]["status"], rows["risk_based_conditional_access"]["reason"]) == expected


# ---- a run: both answer paths, and what stays unchanged -----------------------------------------------------------

TEN_POLICIES = sorted(policy for policy, row in catalogue()["policies"].items() if row["kind"] == "ca_exists")


@pytest.mark.parametrize("policy", TEN_POLICIES)
def test_the_marker_of_a_run_moves_only_a_not_met_answer_of_the_ten_policies(policy: str) -> None:
    evidence = {
        "conditional_access_policies": [], "privileged_roles": [], "scuba_config": {"M365Environment": "commercial"},
        "service_plans": [{"ServicePlanId": "p2", "ServicePlanName": "AAD_PREMIUM_P2"}],
    }
    # A ScubaGear export and a frozen vector have no marker, and a run from before the plans were read has none.
    policies_alone = assess(policy, evidence)
    assert policies_alone["verdict"] == "not_met"
    for state in ("no_enabled_rule", "not_offered"):
        assert assess(policy, {**evidence, "conditional_access_plans": state}) == policies_alone
    expected = {"enabled_rule": "union_possible", "rule_state_unknown": "policy_field_unusable", "truncated": "policy_field_unusable",
                "not_read": "policy_field_unusable"}
    for state in (*expected, "other", None, [], {"collection_status": "not_collected"}):
        answer = assess(policy, {**evidence, "conditional_access_plans": state})
        cell = expected.get(state, "policy_field_unusable") if isinstance(state, str) else "policy_field_unusable"
        assert (answer["verdict"], answer["cell"]) == ("not_assessed", cell), state
        assert "policy plan" in answer["reason_text"]
    unread = {**evidence, "conditional_access_policies": {"collection_status": "not_collected"}, "conditional_access_plans": "no_enabled_rule"}
    assert assess(policy, unread)["cell"] == "section_not_collected"


CA_POLICIES = ("MS.AAD.1.1v1", "MS.AAD.3.1v1", "MS.AAD.3.2v2", "MS.AAD.3.7v1", "MS.AAD.3.8v1", "MS.AAD.3.9v1")
P2_POLICIES = ("MS.AAD.2.1v1", "MS.AAD.2.3v1", "MS.AAD.9.1v1")


def _run(
    tmp_path: Path, plans: dict[str, Any], *policies: dict[str, Any], second_admin: bool = False, p2: bool = True
) -> tuple[Path, int]:
    payloads = _payloads(plans, *policies)
    if second_admin:
        # One Global Administrator is a high finding of its own, which would fail the gates whatever the policies hold.
        identity = payloads["identity"]
        identity["users"]["value"].append(
            {"id": "u-admin-2", "displayName": "Admin Two", "userPrincipalName": "admin2@example.com", "userType": "Member"})
        identity["roleAssignments"]["value"].append(
            {"id": "ra-2", "roleDefinitionId": GLOBAL_ADMIN, "principalId": "u-admin-2", "directoryScopeId": "/"})
    plan = "AAD_PREMIUM_P2" if p2 else "AAD_PREMIUM"
    payloads["licensing"] = {"subscribedSkus": {"value": [{
        "skuPartNumber": plan, "servicePlans": [{
            "servicePlanId": "eec0eb4f-6444-4f95-aba0-50c24d67f998" if p2 else "00000000-0000-4000-8000-000000000001",
            "servicePlanName": plan, "provisioningStatus": "Success", "appliesTo": "User",
        }],
    }], "status": "ok"}}
    payloads["conditional_access"]["conditionalAccessPolicies"]["status"] = "ok"
    sample = tmp_path / "sample.json"
    sample.write_text(json.dumps(payloads), encoding="utf-8")
    code = run_offline(sample, tmp_path, "acme", "plans")
    return tmp_path / "acme-plans", code


def _load(run: Path, name: str) -> Any:
    return json.loads((run / name).read_text(encoding="utf-8"))


def _assess(run: Path, *policies: str) -> dict[str, dict[str, Any]]:
    result = assess_run(run, policies=list(policies))
    return {row["policy_id"]: row for row in result["policies"]}


def _alignment(run: Path) -> dict[str, str]:
    frameworks = _load(run, "reports/report-pack.json")["baseline_alignment"]["frameworks"]
    return {row["control_id"]: row["status"] for row in frameworks["cisa_scuba"]["controls"]}


# Each state of the reading, and for an unread one a refused list, an empty section, refused rules and a contradiction.
ANSWERED = [case for case in WITHHOLDING if case.id in {
    "enabled", "state-missing", "list-cut", "refused", "section-null", "rules-refused", "not-offered-with-a-plan"}]


@pytest.mark.parametrize(("plans", "state"), ANSWERED)
def test_both_answer_paths_withhold_a_negative_answer(tmp_path: Path, plans: dict[str, Any], state: str) -> None:
    run, code = _run(tmp_path, plans)

    assert code == 0, "the plan read alone never makes a run partial"
    manifest = _load(run, "run-manifest.json")
    assert manifest["overall_status"] == "ok" and _load(run, "validation.json")["valid"] is True
    aligned = _alignment(run)
    answers = _assess(run, *CA_POLICIES)
    for policy in CA_POLICIES:
        assert value_rule_verdict(answers[policy]) == "not_assessed", policy
        assert "policy plan" in answers[policy]["rule_precheck"]["reason_text"], policy
        assert answers[policy]["comparison"]["result"] == "not_assessed"
        assert answers[policy]["explainer"]["remediation_steps"], "the answer keeps its explanation"
    for policy in ("MS.AAD.1.1v1", "MS.AAD.3.2v2"):
        assert aligned[policy] == "not_assessed", policy


@pytest.mark.parametrize("plans", [CLEAR, EMPTY, NOT_OFFERED, OLD_RUN], ids=["clear", "empty", "not-offered", "old-run"])
def test_both_answer_paths_keep_a_negative_answer(
    tmp_path: Path, plans: dict[str, Any], old_run_gaps: list[Any]
) -> None:
    run, code = _run(tmp_path, plans)

    assert code == 0
    aligned = _alignment(run)
    answers = _assess(run, *CA_POLICIES, *P2_POLICIES)
    assert set(answers) == {*CA_POLICIES, *P2_POLICIES}
    for policy in (*CA_POLICIES, *P2_POLICIES):
        assert value_rule_verdict(answers[policy]) == "not_met", policy
    for policy in ("MS.AAD.1.1v1", "MS.AAD.3.2v2"):
        assert aligned[policy] == "fail", policy
    assert _load(run, "run-manifest.json")["coverage_gaps"] == old_run_gaps


@pytest.fixture(scope="module")
def old_run_gaps(tmp_path_factory: pytest.TempPathFactory) -> list[Any]:
    run, code = _run(tmp_path_factory.mktemp("without-plans"), OLD_RUN)
    assert code == 0
    return _load(run, "run-manifest.json")["coverage_gaps"]


@pytest.mark.parametrize("plans", [ENABLED, _failed("insufficient_permissions"), CLEAR, OLD_RUN],
                         ids=["enabled", "refused", "clear", "old-run"])
def test_both_answer_paths_keep_a_positive_answer(tmp_path: Path, plans: dict[str, Any]) -> None:
    run, code = _run(tmp_path, plans, _policy(), _block_legacy())

    assert code == 0
    aligned = _alignment(run)
    answers = _assess(run, "MS.AAD.1.1v1", "MS.AAD.3.2v2")
    for policy in ("MS.AAD.1.1v1", "MS.AAD.3.2v2"):
        assert value_rule_verdict(answers[policy]) == "met" and aligned[policy] == "pass", policy


def test_an_exclusion_that_a_plan_rule_may_cover_is_withheld_by_both_paths(tmp_path: Path) -> None:
    run, _code = _run(tmp_path, ENABLED, _excluding("u-other"))

    answer = _assess(run, "MS.AAD.3.2v2")["MS.AAD.3.2v2"]
    assert value_rule_verdict(answer) == "not_assessed" and "policy plan" in answer["rule_precheck"]["reason_text"]
    assert _alignment(run)["MS.AAD.3.2v2"] == "not_assessed"


@pytest.mark.parametrize(("p2", "cell", "reason", "section"), [
    (False, "licence_not_detected", "data_unavailable_no_licence", "service_plans"),
    (True, "union_possible", "data_unusable_policy_set", "conditional_access_policies"),
])
def test_the_policies_that_need_a_licence_are_withheld_too(
    tmp_path: Path, p2: bool, cell: str, reason: str, section: str
) -> None:
    run, code = _run(tmp_path, ENABLED, _policy(state="disabled"), p2=p2)
    answers = _assess(run, *P2_POLICIES)

    assert code == 0 and set(answers) == set(P2_POLICIES)
    for policy in P2_POLICIES:
        answer = answers[policy]
        precheck = answer["rule_precheck"]
        assert value_rule_verdict(answer) == "not_assessed", policy
        assert (precheck["cell"], precheck["reason_code"], precheck["section"]) == (cell, reason, [section]), policy


def test_an_unread_plan_list_is_named_as_a_gap_of_its_own_section(tmp_path: Path) -> None:
    run, code = _run(tmp_path, _failed("insufficient_permissions"), _policy())

    assert code == 0
    manifest = _load(run, "run-manifest.json")
    gaps = [item for gap in manifest["coverage_gaps"] for item in gap.get("section_gaps", [])]
    assert (gaps[0]["collector"], gaps[0]["section"], gaps[0]["status"]) == ("conditional_access", PLANS, "failed")
    ledger = {row["collector"]: row["coverage_status"] for row in _load(run, "normalized/coverage_ledger.json")["records"]}
    assert ledger["conditional_access"].startswith("complete")


BETA_PLANS = "beta:/identity/conditionalAccess/plans"
DEFAULTS_OFF = {"/policies/identitySecurityDefaultsEnforcementPolicy": {"id": "defaults", "isEnabled": False}}


def _live(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, policies: list[dict[str, Any]], *extra: str, lists: Any = None, errors: Any = None) -> Any:
    fake = FakeGraph(lists={"/identity/conditionalAccess/policies": policies, **(lists or {})}, errors=errors, objects=DEFAULTS_OFF)
    code, run = run_collectors(monkeypatch, tmp_path, fake, "conditional_access", *extra)
    return code, run, fake


@pytest.mark.parametrize("status", [400, 404])
def test_a_live_run_in_a_tenant_without_the_preview_is_the_run_it_was(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, status: int) -> None:
    code, run, _fake = _live(monkeypatch, tmp_path, [_block_legacy()], errors={BETA_PLANS: (status, NO_SEGMENT)})

    assert code == 0
    manifest = load(run, "run-manifest.json")
    assert manifest["overall_status"] == "ok" and manifest["coverage_gaps"] == [] and manifest["assurance"]["score"] == 100
    row = next(item for item in load(run, "coverage.json") if item["name"] == PLANS)
    assert (row["status"], row["reason"]) == ("skipped", NOT_OFFERED_REASON)
    gate = gate_findings(run_dir=str(run), fail_on="critical")
    assert gate["status"] == "pass" and not any("section-scoped" in item for item in gate["warnings"])
    statuses = rule_statuses(run)
    assert {status for status, _ in statuses["ca.mfa_not_enforced"]} == {"fail"}
    assert {status for status, _ in statuses["ca.legacy_auth_not_blocked"]} == {"pass"}


@pytest.mark.parametrize("status", [403])
def test_a_live_run_with_a_failed_plan_read_stays_ok_and_keeps_its_positive_answers(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, status: int
) -> None:
    code, run, _fake = _live(monkeypatch, tmp_path, [_block_legacy()], errors={BETA_PLANS: (status, "Not today.")})

    assert code == 0 and load(run, "run-manifest.json")["overall_status"] == "ok"
    assert load(run, "validation.json")["valid"] is True
    statuses = rule_statuses(run)
    assert statuses["ca.mfa_not_enforced"] == {("not_assessed", "policy_plans_not_read")}
    assert {status for status, _ in statuses["ca.legacy_auth_not_blocked"]} == {"pass"}
    gate = gate_findings(run_dir=str(run), fail_on="critical")
    assert gate["status"] == "pass" and any(f"conditional_access.{PLANS}" in item for item in gate["warnings"])
    answers = _assess(run, "MS.AAD.1.1v1", "MS.AAD.3.2v2")
    assert [value_rule_verdict(answers[policy]) for policy in ("MS.AAD.1.1v1", "MS.AAD.3.2v2")] == ["met", "not_assessed"]


def test_a_live_run_with_an_enabled_rule_after_an_access_check(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    lists = {BETA_PLANS: [{"id": PLAN_1, "displayName": "Baseline"}, {"id": PLAN_2, "displayName": "Admins"}],
             f"{BETA_PLANS}/{PLAN_1}/rules": [], f"{BETA_PLANS}/{PLAN_2}/rules": [_rule("r1", "enabled", conditions={"users": {"includeUsers": ["u1"]}})]}
    code, run, fake = _live(monkeypatch, tmp_path, [], "--probe-first", lists=lists)

    assert code == 0 and load(run, "validation.json")["valid"] is True
    assert sum(call.endswith(f"{PLAN_2}/rules") for call in fake.calls) == 1, "the access check stops at the first plan"
    assert load(run, "raw/conditional_access.json")[PLAN_RULES]["value"][1] == {"planId": PLAN_2, "rules": [{"id": "r1", "state": "enabled"}]}
    assert rule_statuses(run)["ca.mfa_not_enforced"] == {("not_assessed", "policy_plans_enabled_rule")}
    inventory = load(run, "api-inventory.json")
    assert inventory["observed_ledger"].get("outside_declared", {}).get("count", 0) == 0
    finding = next(row for row in load(run, "findings/findings.json") if row["id"] == "conditional_access:effective_mfa:unverified")
    assert "Admins" in finding["description"] and "Baseline" not in finding["description"]


def test_a_replayed_failed_or_cut_plan_section_is_scoped_to_itself() -> None:
    payload = {**_failed("graph_transient"), PLAN_RULES: {"value": [], "collection_truncated": True, "truncation_reason": "fanout_limit"},
               "namedLocations": {"value": []}}
    rows = offline_replay.replay_coverage_rows("conditional_access", payload)

    assert {row["name"] for row in rows} == {PLANS, PLAN_RULES} and all(row["section_scoped"] is True for row in rows)
    assert offline_replay.replay_collector_status(rows) == "ok"
    base = offline_replay.replay_coverage_rows("conditional_access", {"namedLocations": {"error": "x", "error_class": "graph_transient"}})
    assert offline_replay.replay_collector_status(base) == "partial"


def test_a_gap_that_a_plan_rule_may_have_closed_is_not_called_resolved(tmp_path: Path) -> None:
    """A tenant moved its policies into a plan and switched them off, or its plans were never read: neither proves a fix."""
    runs = {}
    for name, plans, policies in (("old", OLD_RUN, ()), ("same", OLD_RUN, ()), ("plan", ENABLED, ()), ("fixed", ENABLED, (_policy(),))):
        (tmp_path / name).mkdir()
        runs[name] = {"path": str(_run(tmp_path / name, plans, *policies)[0])}
    finding = "conditional_access:mfa_not_enforced"

    moved = build_finding_delta(runs["old"], runs["plan"])
    assert finding not in {row["id"] for row in moved["resolved"]}
    assert {row["id"]: row["reason"] for row in moved["not_reassessed"]}[finding] == "rule_inputs:policy_plans_enabled_rule"
    assert finding in {row["id"] for row in build_finding_delta(runs["old"], runs["fixed"])["resolved"]}
    # Two runs from before the read compare as they did: the finding stays in both.
    unchanged = build_finding_delta(runs["old"], runs["same"])
    assert not unchanged["resolved"] and not unchanged["not_reassessed"]


def test_a_plan_rule_never_turns_an_answer_into_a_pass() -> None:
    """Whatever the plan sections hold, no rule or verdict becomes better than the policies alone make it."""
    ledger = [{"collector": name, "coverage_status": "complete_exact_scope"} for name in ("conditional_access", "identity", "identity_governance")]
    for policies in ((), (_policy(),), (_excluding("u-1"),), (_excluding(BREAK_GLASS), _block_legacy())):
        old = _snapshot(OLD_RUN, *policies, accounts=["bg@example.com"])
        passed_before = _passing(old, ledger)
        for case in WITHHOLDING:
            assert _passing(_snapshot(case.values[0], *policies, accounts=["bg@example.com"]), ledger) <= passed_before


def _passing(snapshot: dict[str, Any], ledger: list[dict[str, Any]]) -> set[str]:
    alignment = build_baseline_alignment(
        build_findings([], normalized_snapshot=snapshot), normalized_snapshot=snapshot, coverage_ledger=ledger)
    rows = [rule for framework in alignment["frameworks"].values() for control in framework["controls"] for rule in control.get("rule_statuses") or []]
    return {row["rule_id"] for row in rows if row["status"] == "pass" and row["rule_id"].startswith(("ca.", "detection.no_risk"))}


def test_the_reads_are_declared_and_need_no_new_permission() -> None:
    definitions = json.loads((ROOT / "configs/collector-definitions.json").read_text(encoding="utf-8"))["collectors"]["conditional_access"]
    permissions = json.loads((ROOT / "configs/collector-permissions.json").read_text(encoding="utf-8"))
    catalogue = (ROOT / "docs/reference/api-call-catalog.md").read_text(encoding="utf-8")

    assert definitions["query_plan"][-2:] == [PLANS, PLAN_RULES]
    assert definitions["required_permissions"] == ["Policy.Read.All", "Directory.Read.All"] == ConditionalAccessCollector.required_permissions
    assert permissions["collector_permissions"]["conditional_access"]["graph_scopes"] == ["Policy.Read.All", "Directory.Read.All"]
    assert "/identity/conditionalAccess/plans" in catalogue and "/identity/conditionalAccess/plans/{id}/rules" in catalogue


# ---- what a withheld answer means for the gates and the comparisons (#309) --------------------------------------

UNREAD = [
    pytest.param(_failed("graph_http_429"), id="throttled"),
    pytest.param(_failed("insufficient_permissions"), id="refused"),
    pytest.param(ENABLED, id="enabled-rule"),
]
MFA_RULE_ID = "conditional_access:mfa_not_enforced"


def _sealed(tmp_path: Path, name: str, plans: dict[str, Any], *policies: dict[str, Any]) -> Path:
    (tmp_path / name).mkdir()
    return _run(tmp_path / name, plans, *policies, second_admin=True)[0]


def _drift(baseline: Path, current: Path, fail_on: str = "high") -> dict[str, Any]:
    return gate_drift(baseline_run_dir=str(baseline), current_run_dir=str(current), fail_on=fail_on)


@pytest.mark.parametrize("allow_partial", [False, True], ids=["strict", "allow-partial"])
@pytest.mark.parametrize("plans", UNREAD)
def test_the_gate_does_not_pass_on_a_withheld_answer(tmp_path: Path, plans: dict[str, Any], allow_partial: bool) -> None:
    run = _sealed(tmp_path, "run", plans)

    result = gate_findings(run_dir=str(run), fail_on="high", allow_partial=allow_partial)

    assert (result["pass"], result["status"], result["code"]) == (False, "blocked", "incomplete_coverage")
    assert "policy plan" in result["reason"]
    assert {row["rule_id"] for row in result["withheld_answers"]} >= {"ca.mfa_not_enforced", "ca.legacy_auth_not_blocked"}
    assert all(row["severity"] == "high" for row in result["withheld_answers"])
    flags = ["--allow-partial"] if allow_partial else []
    assert product_main(["gate", str(run), "--fail-on", "high", *flags]) == 2


def test_the_gate_counts_a_withheld_answer_only_at_its_severity(tmp_path: Path) -> None:
    run = _sealed(tmp_path, "run", _failed("graph_http_429"))
    withheld = {item.rule_id: item.severity for item in withheld_rules(_snapshot(_failed("graph_http_429")))}

    assert gate_findings(run_dir=str(run), fail_on="critical")["pass"] is True
    assert withheld["ca.mfa_not_enforced"] == "high" and withheld["detection.no_risk_based_policies"] == "medium"
    assert withheld["ca.mfa_split_across_policies"] is None


def test_the_gate_keeps_its_answers_when_nothing_is_withheld(tmp_path: Path) -> None:
    missing = gate_findings(run_dir=str(_sealed(tmp_path, "missing", CLEAR)), fail_on="high")
    met = gate_findings(run_dir=str(_sealed(tmp_path, "met", _failed("graph_http_429"), _phishing_resistant(), _block_legacy())), fail_on="high")

    assert missing["status"] == "fail" and "withheld_answers" not in missing
    assert met["status"] == "pass" and "withheld_answers" not in met


def test_the_drift_gate_calls_what_a_failed_plan_read_hid_newly_assessed(tmp_path: Path) -> None:
    baseline = _sealed(tmp_path, "baseline", _failed("graph_http_429"))
    current = _sealed(tmp_path, "current", CLEAR)

    result = _drift(baseline, current, "medium")

    newly = {row["id"]: row["reason"] for row in result["newly_assessed"]}
    assert newly[MFA_RULE_ID] == "rule_inputs:policy_plans_not_read"
    assert MFA_RULE_ID not in {row["id"] for row in result["new"]}
    assert result["new_at_or_above_threshold"] == [] and result["pass"] is True


def test_the_drift_gate_still_calls_a_gap_new_that_the_baseline_did_not_have(tmp_path: Path) -> None:
    baseline = _sealed(tmp_path, "baseline", _failed("graph_http_429"), _policy(), _block_legacy())
    current = _sealed(tmp_path, "current", CLEAR)

    result = _drift(baseline, current)

    assert MFA_RULE_ID in {row["id"] for row in result["new"]} and result["status"] == "fail"


def test_a_gap_after_an_enabled_rule_went_away_is_new(tmp_path: Path) -> None:
    """The baseline read that a rule was enabled, and the current run that none is: the tenant changed."""
    baseline = _sealed(tmp_path, "baseline", ENABLED)
    current = _sealed(tmp_path, "current", CLEAR)

    result = _drift(baseline, current)

    assert MFA_RULE_ID in {row["id"] for row in result["new"]} and result["status"] == "fail"


@pytest.mark.parametrize("plans", UNREAD)
def test_the_drift_gate_does_not_pass_on_a_withheld_answer(tmp_path: Path, plans: dict[str, Any]) -> None:
    baseline = _sealed(tmp_path, "baseline", CLEAR, _policy(), _block_legacy())
    current = _sealed(tmp_path, "current", plans)

    result = _drift(baseline, current)

    assert (result["pass"], result["status"], result["code"]) == (False, "blocked", "incomplete_coverage")


def test_the_drift_gate_passes_a_gap_it_already_knew(tmp_path: Path) -> None:
    baseline = _sealed(tmp_path, "baseline", CLEAR)
    current = _sealed(tmp_path, "current", _failed("graph_http_429"))

    assert _drift(baseline, current)["pass"] is True


@pytest.mark.parametrize("status", ["accepted_risk", "closed"])
def test_a_gap_that_the_baseline_accepted_does_not_excuse_a_withheld_answer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, status: str,
) -> None:
    """An acceptance that lapsed would fail the gate as reactivated, and a closed gap was not open: neither makes a pass."""
    baseline = _sealed(tmp_path, "baseline", CLEAR)
    current = _sealed(tmp_path, "current", _failed("graph_http_429"))
    waiver = {"rule_id": "ca.mfa_not_enforced", "owner": "ciso", "reason": "temporary", "expires_on": "2999-01-01"}
    verified = gate._verified_run

    def accepted_in_baseline(run_dir: Any, label: str, **options: Any) -> Any:
        bundle, contract, rows, coverage, warnings = verified(run_dir, label, **options)
        if label == "baseline run":
            rows = [{**row, "status": status, "waiver": waiver} if row["id"] == MFA_RULE_ID else row for row in rows]
        return bundle, contract, rows, coverage, warnings

    monkeypatch.setattr(gate, "_verified_run", accepted_in_baseline)
    result = _drift(baseline, current)

    assert (result["pass"], result["code"]) == (False, "incomplete_coverage")
    assert [row["rule_id"] for row in result["withheld_answers"]] == ["ca.mfa_not_enforced"]


def test_a_narrower_administrator_finding_withheld_beside_exclusions_keeps_its_severity() -> None:
    """The policies alone raise it beside a verdict with exclusions, so the gates must see it."""
    policy = _policy()
    policy["conditions"]["users"].update(excludeGroups=["g1"], excludeRoles=["29232cdf-9323-42fd-ade2-1d097af3e4de"])
    rules = {"ca.admin_mfa_role_set_incomplete": "medium", "ca.admin_phishing_resistant_mfa_not_enforced": "low"}
    plain, withheld = (_snapshot(plans, policy) for plans in (CLEAR, ENABLED))

    assert _verdicts(plain)["administrator_mfa"]["verdict"] == "enforced_with_exclusions" and set(rules) <= _rules_of(plain)
    assert "policies_only_readings" not in _verdicts(plain)["administrator_mfa"]
    record = _verdicts(withheld)["administrator_mfa"]
    assert record["verdict"] == record["role_catalog_verdict"] == "unknown"
    assert record["policies_only_readings"]["role_catalog_verdict"] == "not_enforced"
    found = {item.rule_id: item.severity for item in withheld_rules(withheld)}
    assert {rule: found[rule] for rule in rules} == rules
    # A role list that the policies cover is no gap, and a missing control raises no narrower finding beside it.
    policy["conditions"]["users"]["excludeRoles"] = []
    for snapshot in (_snapshot(ENABLED, policy), _snapshot(ENABLED)):
        assert {item.rule_id: item.severity for item in withheld_rules(snapshot)}["ca.admin_mfa_role_set_incomplete"] is None


def _emergency_run(tmp_path: Path, name: str, *, excluded: bool, plans: bool) -> Path:
    users = {"includeUsers": ["All"], "excludeUsers": [BG1] if excluded else []}
    payloads = _emergency_payloads([_emergency_policy("mfa-all", users=users)])
    if not plans:
        del payloads["conditional_access"]["conditionalAccessPlans"]
    folder = tmp_path / name
    folder.mkdir()
    sample = folder / "sample.json"
    sample.write_text(json.dumps(payloads), encoding="utf-8")
    run_offline(sample, folder, "acme", "emergency", break_glass_accounts=["bg1@example.com"])
    return folder / "acme-emergency"


@pytest.mark.parametrize("plans", [False, True], ids=["no-plan-data", "plan-data"])
def test_a_removed_emergency_access_exclusion_is_new(tmp_path: Path, plans: bool) -> None:
    before = _emergency_run(tmp_path, "before", excluded=True, plans=plans)
    after = _emergency_run(tmp_path, "after", excluded=False, plans=plans)
    rule = "ca.break_glass_exclusion_missing"

    deltas = [
        diff_two_runs(before, after)["finding_delta"],
        compare_runs([before, after])["baseline_diff"]["finding_delta"],
    ]
    for delta in deltas:
        assert rule in {row["rule_id"] for row in delta["new"]}
        assert rule not in {row["rule_id"] for row in delta["newly_assessed"]}
    drift = _drift(before, after)
    assert rule in {row["rule_id"] for row in drift["new"]} and drift["status"] == "fail"
    assert product_main(["gate-drift", "--baseline", str(before), "--current", str(after), "--fail-on", "high"]) == 2


def test_a_withheld_single_policy_reading_is_reported_by_a_finding() -> None:
    policies = (_excluding("u-1"), {**_excluding("u-2"), "id": "ca-2"})
    finding_id = "conditional_access:mfa_single_policy:unverified"

    plain, withheld = (build_findings([], normalized_snapshot=_snapshot(plans, *policies)) for plans in (EMPTY, ENABLED))

    assert finding_id not in {row["id"] for row in plain}
    finding, = [row for row in withheld if row["id"] == finding_id]
    assert finding["rule_id"] == "ca.enforcement_unverified" and "one all-users policy" in finding["description"]
    assert "Plan 1" in finding["description"] and finding["returned_value"]["policy_plans"]["state"] == "enabled_rule"


@pytest.mark.parametrize(("plans", "cell", "reason"), [
    pytest.param(ENABLED, "union_possible", "data_unusable_policy_set", id="enabled-rule"),
    pytest.param(_failed("graph_http_429"), "policy_field_unusable", "data_unusable_item_value", id="unread"),
])
def test_the_explainer_sends_the_reader_to_the_plan_rules(tmp_path: Path, plans: dict[str, Any], cell: str, reason: str) -> None:
    run = _sealed(tmp_path, "run", plans)

    answers = _assess(run, *CA_POLICIES, *P2_POLICIES)
    assert set(answers) == {*CA_POLICIES, *P2_POLICIES}
    for policy, answer in answers.items():
        precheck = answer["rule_precheck"]
        assert value_rule_verdict(answer) == "not_assessed", policy
        assert (precheck["cell"], precheck["reason_code"]) == (cell, reason), policy
        assert "policy plan" in precheck["reason_text"].lower(), policy
        steps = " ".join(answer["explainer"]["remediation_steps"])
        assert "rules of the Conditional Access policy plans" in steps, policy
        assert "export it again" not in steps, policy


@pytest.mark.parametrize("status", [400, 404])
def test_the_probe_calls_a_tenant_without_plans_not_applicable(status: int) -> None:
    client = PlanGraph({PLANS_URL: GraphError(NO_SEGMENT, status=status, request=PLANS_URL, error_code="BadRequest" if status == 400 else "ResourceNotFound")})

    row = _capability_row_from_coverage("conditional_access", "app", _row(_collect(client), PLANS))

    assert row["status"] == "not_applicable"
