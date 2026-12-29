"""Coverage for sign-in activity, Intune licence gating, compare markdown, and offline handoff."""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from support import RunBundleBuilder

from auditex import cli as auditex_cli
from auditex.compare import render_compare_markdown
from auditex.reporting import enterprise_handoff, render_enterprise_handoff_markdown
from azure_tenant_audit.api_inventory import build_api_call_inventory
from azure_tenant_audit.capability_gate import (
    classify_capability_blocker,
    intune_license_state,
    relabel_intune_license_blockers,
)
from azure_tenant_audit.collectors.identity import IdentityCollector
from azure_tenant_audit.findings import build_findings
from azure_tenant_audit.graph import GraphError
from azure_tenant_audit.normalize import build_normalized_snapshot
from azure_tenant_audit.run import reconcile_capability_matrix_rows


def _iso(days_ago: int) -> str:
    return (datetime.now(tz=UTC) - timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


# --- identity signInActivity -------------------------------------------------


class _IdentityClient:
    def __init__(self, signin: list[dict[str, Any]] | Exception) -> None:
        self.signin = signin
        self.requests: list[tuple[str, dict[str, Any]]] = []

    def get_json(self, path, params=None, full_url=False):  # noqa: ANN001, ARG002
        self.requests.append((path, dict(params or {})))
        return {"value": [{"id": "org"}]} if path == "/organization" else {"value": []}

    def iter_pages(self, path, params=None):  # noqa: ANN001
        yield {"value": list(self.iter_items(path, params))}

    def iter_items(self, path, params=None, result_limit=None):  # noqa: ANN001, ARG002
        params = dict(params or {})
        self.requests.append((path, params))
        if path == "/users" and "signInActivity" in str(params.get("$select")):
            if isinstance(self.signin, Exception):
                raise self.signin
            return iter(self.signin)
        if path == "/users":
            return iter([{"id": "u1", "accountEnabled": True, "createdDateTime": _iso(400)}])
        return iter([])


def test_identity_collects_signin_activity_with_capped_page_size() -> None:
    client = _IdentityClient([{"id": "u1", "signInActivity": {"lastSuccessfulSignInDateTime": _iso(5)}}])
    result = IdentityCollector().run({"client": client, "top": 999, "page_size": 999})

    assert result.status == "ok"
    signin_requests = [params for path, params in client.requests if "signInActivity" in str(params.get("$select"))]
    assert signin_requests == [{"$select": "id,signInActivity", "$top": "500"}]
    assert result.payload["userSignInActivity"]["value"][0]["id"] == "u1"


@pytest.mark.parametrize(("error", "error_class", "gated"), [
    (GraphError("Tenant does not have a premium license", status=403, request="/users"), "license_required", True),
    (GraphError("Service unavailable after retries", status=503, request="/users"), "graph_transient", False),
])
def test_identity_carries_the_same_signin_gap_in_payload_and_coverage(error, error_class, gated) -> None:
    client = _IdentityClient(error)
    result = IdentityCollector().run({"client": client, "top": 100})

    assert result.status == "partial"
    assert result.payload["users"]["value"][0]["id"] == "u1"
    row = next(item for item in result.coverage or [] if item["name"] == "userSignInActivity")
    section = result.payload["userSignInActivity"]
    assert row["error_class"] == section["error_class"] == error_class
    assert row["status"] == "failed"
    assert row["capability_gated"] is section["capability_gated"] is gated
    assert "sign-in activity unavailable" in result.message
    snapshot = build_normalized_snapshot(tenant_name="t", run_id="r", collector_payloads={"identity": result.payload})
    user = snapshot["users"]["records"][0]
    assert "signin_data_available" not in user
    findings = build_findings([], normalized_snapshot=snapshot)
    assert not [item for item in findings if "stale" in str(item.get("rule_id"))]


def test_a_truncated_signin_list_preserves_its_gap_without_gating_or_guessing() -> None:
    client = _IdentityClient([
        {"id": "different-user", "signInActivity": {"lastSuccessfulSignInDateTime": _iso(5)}},
        {"id": "u1", "signInActivity": {"lastSuccessfulSignInDateTime": _iso(150)}},
    ])
    result = IdentityCollector().run({"client": client, "top": 1})
    row = next(item for item in result.coverage if item["name"] == "userSignInActivity")
    section = result.payload["userSignInActivity"]
    assert result.status == row["status"] == "partial"
    assert row["error_class"] == "collection_limit"
    assert row["collection_truncated"] is section["collection_truncated"] is True
    assert [item["id"] for item in section["value"]] == ["different-user"]
    assert not row.get("capability_gated") and not section.get("capability_gated")
    snapshot = build_normalized_snapshot(tenant_name="t", run_id="r", collector_payloads={"identity": result.payload})
    (user,) = snapshot["users"]["records"]
    assert user["id"] == "u1" and user["signin_data_available"] is False
    assert _stale_findings(result.payload) == []


def _identity_payload(users: list[dict[str, Any]], signin: list[dict[str, Any]] | None) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "users": {"value": users},
        "roleDefinitions": {"value": [{"id": "role-ga", "displayName": "Global Administrator"}]},
        "roleAssignments": {"value": [{"id": "ra-1", "principalId": "admin-1", "roleDefinitionId": "role-ga"}]},
    }
    if signin is None:
        payload["userSignInActivity"] = {"error": "forbidden", "error_class": "insufficient_permissions"}
    else:
        payload["userSignInActivity"] = {"value": signin}
    return payload


def _stale_findings(payload: dict[str, Any]) -> list[dict[str, Any]]:
    snapshot = build_normalized_snapshot(tenant_name="t", run_id="r", collector_payloads={"identity": payload})
    return [
        item
        for item in build_findings([], normalized_snapshot=snapshot)
        if item.get("rule_id") in {"identity.stale_enabled_account", "identity.privileged_stale_account"}
    ]


def test_stale_and_privileged_stale_findings_fire_from_signin_activity() -> None:
    users = [
        {"id": "user-1", "userPrincipalName": "old@contoso.test", "accountEnabled": True, "createdDateTime": _iso(400)},
        {"id": "user-2", "userPrincipalName": "never@contoso.test", "accountEnabled": True, "createdDateTime": _iso(200)},
        {"id": "user-3", "userPrincipalName": "active@contoso.test", "accountEnabled": True, "createdDateTime": _iso(400)},
        {"id": "user-4", "userPrincipalName": "new@contoso.test", "accountEnabled": True, "createdDateTime": _iso(10)},
        {"id": "user-5", "userPrincipalName": "disabled@contoso.test", "accountEnabled": False, "createdDateTime": _iso(400)},
        {"id": "admin-1", "userPrincipalName": "admin@contoso.test", "accountEnabled": True, "createdDateTime": _iso(400)},
    ]
    signin = [
        {"id": "user-1", "signInActivity": {"lastSuccessfulSignInDateTime": _iso(120), "lastSignInDateTime": _iso(3)}},
        {"id": "user-2", "signInActivity": None},
        {"id": "user-3", "signInActivity": {"lastSuccessfulSignInDateTime": _iso(2)}},
        {"id": "user-4", "signInActivity": None},
        {"id": "user-5", "signInActivity": None},
        {"id": "admin-1", "signInActivity": {"lastSuccessfulSignInDateTime": _iso(150)}},
    ]
    findings = _stale_findings(_identity_payload(users, signin))
    by_rule: dict[str, set[str]] = {}
    for item in findings:
        by_rule.setdefault(item["rule_id"], set()).update(item["affected_objects"])

    assert by_rule["identity.stale_enabled_account"] == {"old@contoso.test", "never@contoso.test"}
    assert by_rule["identity.privileged_stale_account"] == {"admin@contoso.test"}
    privileged = next(item for item in findings if item["rule_id"] == "identity.privileged_stale_account")
    assert privileged["severity"] == "high"
    assert privileged["evidence"]["privileged_roles"] == ["Global Administrator"]
    assert privileged["framework_mappings"]["mcsb"]


def test_stale_findings_stay_silent_without_signin_data() -> None:
    users = [{"id": "user-1", "accountEnabled": True, "createdDateTime": _iso(400)}]
    assert _stale_findings(_identity_payload(users, None)) == []


# --- reports_usage concealed names ------------------------------------------


def test_reports_usage_concealed_names_finding() -> None:
    payload = {"reportSettings": {"value": [{"id": "reportSettings", "displayConcealedNames": True}]}}
    snapshot = build_normalized_snapshot(tenant_name="t", run_id="r", collector_payloads={"reports_usage": payload})
    findings = [item for item in build_findings([], normalized_snapshot=snapshot) if item["rule_id"] == "reports_usage.concealed_names"]
    assert len(findings) == 1
    assert findings[0]["severity"] == "low"
    assert "hashed" in findings[0]["description"]

    payload["reportSettings"]["value"][0]["displayConcealedNames"] = False
    snapshot = build_normalized_snapshot(tenant_name="t", run_id="r", collector_payloads={"reports_usage": payload})
    assert not [item for item in build_findings([], normalized_snapshot=snapshot) if item["rule_id"] == "reports_usage.concealed_names"]


# --- API inventory beta tracking ---------------------------------------------


def test_api_inventory_records_api_version_for_beta_and_v1_calls() -> None:
    inventory = build_api_call_inventory(
        platform="m365",
        selected_collectors=["intune_depth"],
        capability_rows=[],
        coverage_rows=[
            {"collector": "intune_depth", "type": "graph", "name": "deviceConfigurations", "endpoint": "/deviceManagement/deviceConfigurations", "status": "ok"},
            {
                "collector": "intune_depth",
                "type": "graph",
                "name": "deviceManagementScripts",
                "endpoint": "https://graph.microsoft.com/beta/deviceManagement/deviceManagementScripts",
                "api_version": "beta",
                "status": "ok",
            },
        ],
        data_handling={},
    )
    versions = {call["name"]: call["api_version"] for call in inventory["observed_calls"]}
    assert versions == {"deviceConfigurations": "v1.0", "deviceManagementScripts": "beta"}
    assert inventory["counts"]["beta_calls"] == 1
    assert inventory["safety"]["read_only"] is True


# --- Intune licence vs scope -------------------------------------------------


_INTUNE_FORBIDDEN = {
    "collector": "intune",
    "type": "graph",
    "name": "managedDevices",
    "endpoint": "/deviceManagement/managedDevices",
    "status": "failed",
    "error_class": "insufficient_permissions",
    "error": '{"ErrorCode":"Forbidden","Message":"..."}',
}


def _licensing(skus: list[dict[str, Any]]) -> dict[str, Any]:
    return {"licensing": {"subscribedSkus": {"value": skus}}}


def _reconciled_blocker(collector_payloads: dict[str, Any] | None) -> str:
    coverage = relabel_intune_license_blockers([dict(_INTUNE_FORBIDDEN)], collector_payloads)
    rows = reconcile_capability_matrix_rows(
        [
            {
                "collector": "intune",
                "status": "supported_exact_scope",
                "reason": "required_permissions_present",
                "required_permissions": ["DeviceManagementManagedDevices.Read.All"],
                "missing_permissions": [],
            }
        ],
        [{"name": "intune", "status": "partial"}],
        coverage_rows=coverage,
        collector_payloads=collector_payloads,
    )
    return rows[0]["blocker_kind"]


def test_intune_forbidden_without_intune_sku_is_classified_as_license() -> None:
    payloads = _licensing(
        [{"skuPartNumber": "O365_BUSINESS_PREMIUM", "capabilityStatus": "Enabled", "servicePlans": [{"servicePlanName": "EXCHANGE_S_STANDARD"}]}]
    )
    assert intune_license_state(payloads) == "absent"
    relabelled = relabel_intune_license_blockers([dict(_INTUNE_FORBIDDEN)], payloads)
    assert relabelled[0]["error_class"] == "license_required"
    assert relabelled[0]["original_error_class"] == "insufficient_permissions"
    assert _reconciled_blocker(payloads) == "license"


@pytest.mark.parametrize("plan", ["INTUNE_O365", "Intune_Defender"])
def test_a_plan_named_intune_without_intune_is_no_intune_licence(plan: str) -> None:
    payloads = _licensing(
        [{"skuPartNumber": "ENTERPRISEPACK", "capabilityStatus": "Enabled",
          "servicePlans": [{"servicePlanName": plan, "provisioningStatus": "Success"}]}]
    )
    assert intune_license_state(payloads) == "absent"
    assert _reconciled_blocker(payloads) == "license"


def test_a_cut_licence_list_does_not_prove_that_intune_is_missing() -> None:
    skus = [{"skuPartNumber": "FLOW_FREE", "capabilityStatus": "Enabled", "servicePlans": []}]
    cut = {"licensing": {"subscribedSkus": {"value": skus, "collection_truncated": True}}}
    assert intune_license_state(cut) == "unknown"
    assert _reconciled_blocker(cut) == "auth_scope"
    skus.append({"skuPartNumber": "SPE_E5", "capabilityStatus": "Enabled"})
    assert intune_license_state(cut) == "present"


def test_intune_forbidden_with_intune_sku_stays_auth_scope() -> None:
    payloads = _licensing(
        [{"skuPartNumber": "CUSTOM", "capabilityStatus": "Enabled", "servicePlans": [{"servicePlanName": "INTUNE_A", "provisioningStatus": "Success"}]}]
    )
    assert intune_license_state(payloads) == "present"
    assert relabel_intune_license_blockers([dict(_INTUNE_FORBIDDEN)], payloads)[0]["error_class"] == "insufficient_permissions"
    assert _reconciled_blocker(payloads) == "auth_scope"


def test_intune_forbidden_without_licensing_data_stays_auth_scope() -> None:
    assert intune_license_state({}) == "unknown"
    assert intune_license_state({"licensing": {"subscribedSkus": {"error": "x", "error_class": "insufficient_permissions"}}}) == "unknown"
    assert _reconciled_blocker({}) == "auth_scope"


@pytest.mark.parametrize("bad_sku", [None, 7, {}, {"skuPartNumber": []},
                                     {"skuPartNumber": "SPE_E5", "capabilityStatus": []},
                                     {"skuPartNumber": "OTHER", "servicePlans": [None]}])
def test_unreadable_skus_do_not_prove_absence_or_hide_an_entitlement(bad_sku) -> None:
    inactive = {"skuPartNumber": "SPE_E5", "capabilityStatus": "Suspended"}
    entitled = {"skuPartNumber": "SPE_E5", "capabilityStatus": "Enabled"}
    assert intune_license_state(_licensing([])) == "absent"
    assert intune_license_state(_licensing([bad_sku])) == "unknown"
    assert intune_license_state(_licensing([inactive, bad_sku])) == "unknown"
    assert intune_license_state(_licensing([bad_sku, inactive])) == "unknown"
    assert intune_license_state(_licensing([entitled, bad_sku])) == "present"
    assert intune_license_state(_licensing([bad_sku, entitled])) == "present"


def test_missing_scope_wins_over_licence_signal() -> None:
    row = {
        "collector": "intune",
        "status": "partial",
        "missing_permissions": ["DeviceManagementManagedDevices.Read.All"],
        "license_state": "absent",
        "endpoint_statuses": [{"name": "managedDevices", "status": "failed", "error_class": "license_required"}],
    }
    assert classify_capability_blocker(row)["blocker_kind"] == "auth_scope"


# --- compare --format md -----------------------------------------------------


def _run_with_findings(
    tmp_path: Path,
    name: str,
    created: str,
    findings: list[dict[str, Any]],
    grade: str,
    collectors: dict[str, str] | None = None,
    rule_parameters: dict[str, Any] | None = None,
) -> Path:
    """A run whose summary lists these collectors (default: identity completed)."""
    statuses = {"identity": "ok"} if collectors is None else collectors
    return (
        RunBundleBuilder(tmp_path, name=name)
        .manifest(run_id=name, created_utc=created, **({"rule_parameters": rule_parameters} if rule_parameters else {}))
        .summary(collectors=[{"name": key, "status": value, "item_count": 1} for key, value in statuses.items()])
        .report_pack(
            summary={"tenant_name": "acme", "overall_status": "ok", "finding_count": len(findings), "risk": {"grade": grade, "score": 10}},
            findings=findings,
        )
        .build()
    )


def test_compare_markdown_summarises_new_resolved_and_changed_findings(tmp_path: Path, capsys) -> None:
    before = _run_with_findings(
        tmp_path,
        "run-a",
        "2026-09-01T00:00:00Z",
        [
            {"id": "f-keep", "rule_id": "x.keep", "severity": "medium", "status": "open", "title": "Kept finding", "collector": "identity"},
            {"id": "f-gone", "rule_id": "x.gone", "severity": "high", "status": "open", "title": "Fixed finding", "collector": "identity"},
        ],
        "high",
    )
    after = _run_with_findings(
        tmp_path,
        "run-b",
        "2026-09-20T00:00:00Z",
        [
            {"id": "f-keep", "rule_id": "x.keep", "severity": "high", "status": "open", "title": "Kept finding"},
            {"id": "f-new", "rule_id": "x.new", "severity": "critical", "status": "open", "title": "Brand new finding"},
        ],
        "critical",
    )

    rc = auditex_cli.main(["compare", "--run-dir", str(before), "--run-dir", str(after), "--format", "md"])
    output = capsys.readouterr().out

    assert rc == 0
    assert "# Auditex Run Comparison" in output
    assert "Risk grade: high -> critical" in output
    assert "New findings: 1 (critical 1)" in output
    assert "Resolved findings: 1 (high 1)" in output
    assert "Changed findings: 1 (high 1)" in output
    assert "| critical | Brand new finding (ID f-new) | x.new |" in output
    assert "| Severity now | Severity before | Status now | Status before | Finding | Rule |" in output
    assert "| high | medium | open | open | Kept finding (ID f-keep) | x.keep |" in output
    assert "Not reassessed findings: 0 (none)" in output


def test_compare_markdown_does_not_call_lost_coverage_resolved(tmp_path: Path, capsys) -> None:
    gone = {"id": "f-gone", "rule_id": "x.gone", "severity": "high", "status": "open", "title": "Unseen finding", "collector": "teams"}
    fixed = {"id": "f-fixed", "rule_id": "x.fixed", "severity": "medium", "status": "open", "title": "Fixed finding", "collector": "identity"}
    before = _run_with_findings(tmp_path, "run-a", "2026-09-01T00:00:00Z", [gone, fixed], "high", {"identity": "ok", "teams": "ok"})
    after = _run_with_findings(tmp_path, "run-b", "2026-09-20T00:00:00Z", [], "clean", {"identity": "ok", "teams": "failed"})

    rc = auditex_cli.main(["compare", "--run-dir", str(before), "--run-dir", str(after), "--format", "md"])
    output = capsys.readouterr().out

    assert rc == 0
    assert "Resolved findings: 1 (medium 1)" in output
    assert "Not reassessed findings: 1 (high 1)" in output
    assert "| high | Unseen finding (ID f-gone) | x.gone | collector_failed |" in output


def test_finding_delta_marks_unknown_collectors_and_missing_coverage_as_not_reassessed(tmp_path: Path) -> None:
    from auditex.compare import build_finding_delta

    unattributed = {"id": "f-1", "rule_id": "x.one", "severity": "high", "status": "open", "title": "No collector"}
    not_run = {"id": "f-2", "rule_id": "x.two", "severity": "low", "status": "open", "title": "Collector not run", "collector": "teams"}
    before = _run_with_findings(tmp_path, "run-a", "2026-09-01T00:00:00Z", [unattributed, not_run], "high")
    after = _run_with_findings(tmp_path, "run-b", "2026-09-20T00:00:00Z", [], "clean")

    delta = build_finding_delta({"path": str(before)}, {"path": str(after)})

    assert delta["resolved"] == []
    assert {row["id"]: row["reason"] for row in delta["not_reassessed"]} == {
        "f-1": "collector_unknown",
        "f-2": "collector_not_run",
    }


def test_compare_defaults_to_json(tmp_path: Path, capsys) -> None:
    import json

    before = _run_with_findings(tmp_path, "run-a", "2026-09-01T00:00:00Z", [], "clean")
    after = _run_with_findings(tmp_path, "run-b", "2026-09-02T00:00:00Z", [], "clean")
    assert auditex_cli.main(["compare", "--run-dir", str(before), "--run-dir", str(after)]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert len(payload["runs"]) == 2


def test_compare_markdown_handles_blocked_and_single_run() -> None:
    assert "At least two runs" in render_compare_markdown({"runs": [{"run_id": "only"}]})
    blocked = render_compare_markdown(
        {
            "runs": [{"run_id": "a"}, {"run_id": "b"}],
            "baseline_diff": {"status": "blocked", "reason": "same_tenant_required"},
        }
    )
    assert "Status: blocked (same_tenant_required)" in blocked


# --- offline handoff -----------------------------------------------------------


def test_offline_handoff_prints_live_readiness_not_applicable(tmp_path: Path) -> None:
    run_dir = (
        RunBundleBuilder(tmp_path)
        .manifest(mode="offline")
        .report_pack(summary={"tenant_name": "acme", "overall_status": "ok"}, findings=[], evidence_paths=[])
        .build()
    )
    payload = enterprise_handoff(run_dir)
    assert payload["quality"]["live_readiness"] == "n/a (offline)"
    assert "- Live readiness: n/a (offline)" in render_enterprise_handoff_markdown(payload)


def test_live_handoff_keeps_trust_level(tmp_path: Path) -> None:
    run_dir = (
        RunBundleBuilder(tmp_path)
        .live_readiness({"trust_level": "partial"})
        .report_pack(summary={"tenant_name": "acme", "overall_status": "ok"}, findings=[], evidence_paths=[])
        .build()
    )
    assert "- Live readiness: partial" in render_enterprise_handoff_markdown(enterprise_handoff(run_dir))


def _write_normalized(run_dir: Path, name: str, payload: dict[str, Any]) -> None:
    import json

    path = run_dir / "normalized" / f"{name}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload), encoding="utf-8")


def _admin_set_section(state: str, *reasons: str) -> dict[str, Any]:
    summary = {"kind": "effective_admin_set_summary", "key": "effective_admin_set_summary:summary", "state": state, "reasons": list(reasons)}
    return {"kind": "effective_admin_set", "records": [summary]}


def _verdict_section(verdict: str) -> dict[str, Any]:
    record = {"kind": "identity_control_verdict", "key": "identity_control_verdict:effective_mfa", "control": "effective_mfa", "verdict": verdict}
    return {"kind": "identity_control_verdicts", "records": [record]}


def test_a_finding_that_vanished_because_the_administrator_set_became_unknown_is_not_resolved(tmp_path: Path) -> None:
    from auditex.compare import build_finding_delta

    singleton = {
        "id": "identity:global_admin_singleton",
        "rule_id": "identity.global_admin_singleton",
        "severity": "high",
        "status": "open",
        "title": "Only one Global Administrator observed",
        "collector": "identity",
    }
    before = _run_with_findings(tmp_path, "run-a", "2026-09-01T00:00:00Z", [singleton], "high")
    unknown = _run_with_findings(tmp_path, "run-b", "2026-09-20T00:00:00Z", [], "clean")
    complete = _run_with_findings(tmp_path, "run-c", "2026-09-21T00:00:00Z", [], "clean")
    missing = _run_with_findings(tmp_path, "run-d", "2026-09-22T00:00:00Z", [], "clean")
    _write_normalized(unknown, "effective_admin_set", _admin_set_section("unknown", "role_eligibility_schedules_absent"))
    _write_normalized(complete, "effective_admin_set", _admin_set_section("complete"))

    gone_unknown = build_finding_delta({"path": str(before)}, {"path": str(unknown)})
    gone_complete = build_finding_delta({"path": str(before)}, {"path": str(complete)})
    gone_missing = build_finding_delta({"path": str(before)}, {"path": str(missing)})

    assert gone_unknown["resolved"] == []
    assert gone_unknown["not_reassessed"][0]["reason"] == "rule_inputs:admin_set_unknown:role_eligibility_schedules_absent"
    assert [row["id"] for row in gone_complete["resolved"]] == [singleton["id"]]
    # A later run that wrote no administrator set cannot say the finding was fixed either.
    assert gone_missing["resolved"] == []
    assert gone_missing["not_reassessed"][0]["reason"] == "rule_inputs:admin_set_not_collected"


def test_a_conditional_access_finding_is_not_resolved_when_the_mfa_verdict_became_unknown(tmp_path: Path) -> None:
    from auditex.compare import build_finding_delta

    finding_row = {
        "id": "conditional_access:mfa_not_enforced",
        "rule_id": "ca.mfa_not_enforced",
        "severity": "high",
        "status": "open",
        "title": "MFA is not enforced",
        "collector": "conditional_access",
    }
    collectors = {"identity": "ok", "conditional_access": "ok"}
    # The verdict rules read the emergency-access list, so each run records the list it judged with.
    recorded = {"break_glass_accounts": []}
    before = _run_with_findings(tmp_path, "run-a", "2026-09-01T00:00:00Z", [finding_row], "high", collectors, recorded)
    unknown = _run_with_findings(tmp_path, "run-b", "2026-09-20T00:00:00Z", [], "clean", collectors, recorded)
    enforced = _run_with_findings(tmp_path, "run-c", "2026-09-21T00:00:00Z", [], "clean", collectors, recorded)
    unrecorded = _run_with_findings(tmp_path, "run-d", "2026-09-22T00:00:00Z", [], "clean", collectors)
    for run, verdict in ((unknown, "unknown"), (enforced, "enforced"), (unrecorded, "enforced")):
        _write_normalized(run, "identity_control_verdicts", _verdict_section(verdict))

    gone_unknown = build_finding_delta({"path": str(before)}, {"path": str(unknown)})
    gone_enforced = build_finding_delta({"path": str(before)}, {"path": str(enforced)})
    gone_unrecorded = build_finding_delta({"path": str(before)}, {"path": str(unrecorded)})

    assert gone_unknown["resolved"] == []
    assert gone_unknown["not_reassessed"][0]["reason"] == "rule_inputs:verdict_unknown:effective_mfa"
    assert [row["id"] for row in gone_enforced["resolved"]] == [finding_row["id"]]
    # A later run that did not record the list it judged with cannot say the finding was fixed.
    assert gone_unrecorded["resolved"] == []
    assert gone_unrecorded["not_reassessed"][0]["reason"] == "rule_parameters_unrecorded:break_glass_accounts"


def test_reassessment_gap_without_the_later_snapshot_is_not_reassessed_for_a_rule_with_an_input_check() -> None:
    from auditex.compare import reassessment_gap

    coverage = {"identity": {"complete": True, "status": "complete_exact_scope"}}
    guarded = {"rule_id": "identity.global_admin_singleton", "collector": "identity"}
    plain = {"rule_id": "x.plain", "collector": "identity"}

    assert reassessment_gap(guarded, coverage) == "rule_inputs:inputs_not_available"
    assert reassessment_gap(plain, coverage) is None


def test_finding_delta_needs_every_collector_the_rule_reads_to_have_completed(tmp_path: Path) -> None:
    from auditex.compare import build_finding_delta

    mfa = {
        "id": "identity:global_admin_mfa_not_registered:u1",
        "rule_id": "identity.global_admin_mfa_not_registered",
        "severity": "critical",
        "status": "open",
        "title": "Global Administrator is not registered for MFA",
        "collector": "auth_methods",
    }
    before = _run_with_findings(tmp_path, "run-a", "2026-09-01T00:00:00Z", [mfa], "critical", {"auth_methods": "ok", "identity": "ok"})
    blocked = _run_with_findings(tmp_path, "run-b", "2026-09-20T00:00:00Z", [], "clean", {"auth_methods": "ok", "identity": "failed"})
    complete = _run_with_findings(tmp_path, "run-c", "2026-09-21T00:00:00Z", [], "clean", {"auth_methods": "ok", "identity": "ok"})
    _write_normalized(complete, "effective_admin_set", _admin_set_section("complete"))

    lost = build_finding_delta({"path": str(before)}, {"path": str(blocked)})
    fixed = build_finding_delta({"path": str(before)}, {"path": str(complete)})

    assert lost["resolved"] == []
    assert lost["not_reassessed"][0]["reason"] == "rule_collector_failed:identity"
    assert [row["id"] for row in fixed["resolved"]] == [mfa["id"]]
    assert fixed["not_reassessed"] == []


def test_blocked_compare_markdown_states_the_reason_before_the_comparison_detail() -> None:
    blocked = render_compare_markdown(
        {
            "runs": [{"run_id": "a"}, {"run_id": "b"}],
            "baseline_diff": {"status": "blocked", "code": "gate", "reason": "same_tenant_required"},
        }
    )
    lines = blocked.splitlines()

    assert lines[2].startswith("**Blocked [gate]: no comparison was made.**") and "same_tenant_required" in lines[2]
    assert "Status: blocked (same_tenant_required)" in blocked


def test_compare_markdown_tells_an_empty_successful_comparison_from_a_blocked_one(tmp_path) -> None:  # noqa: ANN001
    before = _run_with_findings(tmp_path, "run-a", "2026-09-01T00:00:00Z", [], "clean")
    after = _run_with_findings(tmp_path, "run-b", "2026-09-02T00:00:00Z", [], "clean")
    from auditex.compare import compare_runs

    text = render_compare_markdown(compare_runs([str(before), str(after)]))

    assert "- Status: compared; no differences found" in text
    assert "Blocked" not in text
