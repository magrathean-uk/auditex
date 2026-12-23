"""Rules, framework tables, waivers and the breach sweep: evidence that is missing, cut or stale is never a pass."""
from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from azure_tenant_audit import breach
from azure_tenant_audit.baselines import build_baseline_alignment, rule_inputs_gap
from azure_tenant_audit.breach.report import build_breach_sweep, render_markdown_lines
from azure_tenant_audit.findings import build_findings, build_report_pack
from azure_tenant_audit.identity_controls import (
    SCUBA_PRIVILEGED_ROLES,
    AdminScope,
    Evidence,
    evaluate_administrator_mfa,
)
from azure_tenant_audit.normalize import build_normalized_snapshot
from azure_tenant_audit.output import AuditWriter
from azure_tenant_audit.waivers import WaiverFileError, load_waivers

NOW = datetime(2026, 11, 29, tzinfo=UTC)
GLOBAL_ADMIN = "62e90394-69f5-4237-9190-012177145e10"
EXCHANGE_ADMIN = "29232cdf-9323-42fd-ade2-1d097af3e4de"
CA_RULE = "breach.ca_exclusion_recent"
CONSENT_RULE = "breach.consent_granted_recent"
FIC_RULE = "breach.federated_credential_added"
PRINCIPAL = "00000000-0000-0000-0000-000000000011"
CREDENTIAL = "00000000-0000-0000-0000-000000000012"


def _section(*records: dict[str, Any]) -> dict[str, Any]:
    return {"records": list(records)}


def _ledger(*collectors: str) -> list[dict[str, Any]]:
    return [{"collector": name, "coverage_status": "complete_exact_scope"} for name in collectors]


def _snapshot(payloads: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
    return build_normalized_snapshot(tenant_name="example", run_id="r", collector_payloads=payloads, **kwargs)


def _by_rule(snapshot: dict[str, Any], rule_id: str) -> list[dict[str, Any]]:
    return [row for row in build_findings([], normalized_snapshot=snapshot, now=NOW) if row.get("rule_id") == rule_id]


def _breach(snapshot: dict[str, Any], rule_id: str) -> list[dict[str, Any]]:
    return [row for row in breach.run_rules(snapshot, now=NOW) if row["rule_id"] == rule_id]


def _aligned_rule(rule_id: str, snapshot: dict[str, Any], *collectors: str, findings: Any = ()) -> dict[str, Any]:
    alignment = build_baseline_alignment(
        list(findings),
        normalized_snapshot=snapshot,
        coverage_ledger=_ledger(*collectors),
        mappings={rule_id: {"cis_m365_v7": ["T.1"]}},
        breach_as_of=NOW,
    )
    (control,) = alignment["frameworks"]["cis_m365_v7"]["controls"]
    (row,) = control["rule_statuses"]
    return row


# --- Conditional Access exclusions ---------------------------------------------------------------------------


def _ca_policy(modified: str | None = "2026-11-20T10:00:00Z", **exclusions: Any) -> dict[str, Any]:
    return {
        "id": "policy-1",
        "displayName": "Require MFA",
        "state": "enabled",
        "modifiedDateTime": modified,
        "conditions": {"users": {"includeUsers": ["All"], **exclusions}},
        "grantControls": {"operator": "OR", "builtInControls": ["mfa"]},
    }


def _ca_snapshot(policy: dict[str, Any], *, audit: dict[str, Any] | None = None, **kwargs: Any) -> dict[str, Any]:
    payloads: dict[str, Any] = {
        "identity": {
            "users": {
                "value": [
                    {"id": "ga-1", "displayName": "Admin One", "userPrincipalName": "admin1@example.com"},
                    {"id": "bg-1", "displayName": "Emergency Access 01", "userPrincipalName": "ea01@example.com"},
                ]
            },
            "roleDefinitions": {"value": [{"id": GLOBAL_ADMIN, "displayName": "Global Administrator"}]},
            "roleAssignments": {
                "value": [
                    {"id": f"ra-{name}", "principalId": name, "roleDefinitionId": GLOBAL_ADMIN} for name in ("ga-1", "bg-1")
                ]
            },
        },
        "conditional_access": {"conditionalAccessPolicies": {"value": [policy]}},
    }
    if audit is not None:
        payloads["security"] = {"breachAudits": audit}
    return _snapshot(payloads, **kwargs)


@pytest.mark.parametrize("exclusion", [{"excludeUsers": ["ga-1"]}, {"excludeRoles": [GLOBAL_ADMIN]}])
def test_an_excluded_global_administrator_is_reported_without_an_operator_list(exclusion: dict[str, Any]) -> None:
    (finding,) = _breach(_ca_snapshot(_ca_policy(**exclusion)), CA_RULE)

    assert finding["returned_value"]["excluded"] == next(iter(exclusion.values()))


def test_a_break_glass_name_or_an_operator_entry_still_exempts_an_exclusion() -> None:
    assert _breach(_ca_snapshot(_ca_policy(excludeUsers=["bg-1"])), CA_RULE) == []
    listed = _ca_snapshot(_ca_policy(excludeUsers=["ga-1"]), break_glass_accounts=["admin1@example.com"])
    assert _breach(listed, CA_RULE) == []


def test_a_recent_exclusion_of_guests_alone_is_reported() -> None:
    policy = _ca_policy(excludeGuestsOrExternalUsers={"guestOrExternalUserTypes": "b2bCollaborationGuest,serviceProvider"})

    (finding,) = _breach(_ca_snapshot(policy), CA_RULE)

    assert finding["returned_value"]["excluded"] == ["b2bCollaborationGuest", "serviceProvider"]


def _audit(*events: dict[str, Any], **changes: Any) -> dict[str, Any]:
    return {
        "value": list(events),
        "window_start": "2026-10-30T00:00:00Z",
        "window_end": "2026-11-29T00:00:00Z",
        "covered_start": "2026-10-30T00:00:00Z",
        "retention_days": 30,
        "activities": [
            {"activity": name, "status": "ok", "item_count": 0, "collection_truncated": False}
            for name in breach.audit_activities("m365")
        ],
        **changes,
    }


def test_a_stale_replay_of_a_conditional_access_exclusion_is_never_clear() -> None:
    snapshot = _ca_snapshot(_ca_policy("2026-11-24T00:00:00Z", excludeUsers=["user-1"]), audit=_audit())
    ledger = _ledger("conditional_access", "identity", "security")

    def signal(now: datetime) -> dict[str, Any]:
        block = build_breach_sweep(provider="m365", findings=[], normalized_snapshot=snapshot, coverage_ledger=ledger, now=now)
        assert block is not None
        return next(row for row in block["signals"] if row["id"] == "m365.ca_exclusion")

    later = signal(NOW + timedelta(days=40))
    assert (later["status"], later["reason"]) == ("partial", "audit_span_short:0")
    assert signal(NOW)["reason"] is None


# --- application changes seen in a short, failed or cut audit read --------------------------------------------


def _consent_event() -> dict[str, Any]:
    entry = (
        "[[Id: grant, ClientId: {client}, PrincipalId: omitted, ResourceId: omitted, ConsentType: Principal, "
        "Scope: {scope}, CreatedDateTime: , LastModifiedDateTime ]]"
    )
    value = f"{entry.format(client=PRINCIPAL, scope='User.Read')} => {entry.format(client=PRINCIPAL, scope='Mail.Send')}; "
    return {
        "id": "event-consent",
        "activityDateTime": "2026-11-27T00:00:00Z",
        "activityDisplayName": "Consent to application",
        "category": "ApplicationManagement",
        "result": "success",
        "targetResources": [
            {
                "id": PRINCIPAL,
                "modifiedProperties": [
                    {"displayName": "ConsentAction.Permissions", "oldValue": None, "newValue": json.dumps(value)}
                ],
            }
        ],
    }


def _credential_event() -> dict[str, Any]:
    added = {"Id": CREDENTIAL, "Issuer": "https://oidc.example.com/x", "Subject": "s", "Name": "n", "Audiences": ["a"]}
    return {
        "id": "event-credential",
        "activityDateTime": "2026-11-27T00:00:00Z",
        "activityDisplayName": "Update application",
        "category": "ApplicationManagement",
        "result": "success",
        "targetResources": [
            {
                "id": PRINCIPAL,
                "modifiedProperties": [
                    {"displayName": "FederatedIdentityCredentials", "oldValue": "[]", "newValue": json.dumps([added])}
                ],
            }
        ],
    }


def _audit_snapshot(**changes: Any) -> dict[str, Any]:
    return _snapshot({"security": {"breachAudits": _audit(_consent_event(), _credential_event(), **changes)}})


def _streams(name: str, **outcome: Any) -> list[dict[str, Any]]:
    return [{**row, **(outcome if row["activity"] == name else {})} for row in _audit()["activities"]]


def test_a_change_seen_in_a_seven_day_read_is_reported_and_the_gap_is_kept() -> None:
    snapshot = _audit_snapshot(covered_start="2026-11-22T00:00:00Z", retention_days=7)

    assert _breach(snapshot, CONSENT_RULE) and _breach(snapshot, FIC_RULE)
    gaps, _ = breach.consent.recent_consent_coverage(snapshot, now=NOW, window_days=30)
    assert gaps == {CONSENT_RULE: "audit_span_short:7"}


@pytest.mark.parametrize("outcome", [{"status": "failed", "error_class": "throttled"}, {"collection_truncated": True}])
def test_a_failed_or_cut_stream_does_not_discard_what_another_stream_returned(outcome: dict[str, Any]) -> None:
    snapshot = _audit_snapshot(activities=_streams("Update service principal", **outcome))

    assert _breach(snapshot, FIC_RULE)
    gaps, _ = breach.credentials.federated_credential_coverage(snapshot, now=NOW, window_days=30)
    assert gaps == {FIC_RULE: "collector_partial"}


# --- breach gaps reach the framework tables --------------------------------------------------------------------


def _grant_snapshot(*extra: dict[str, Any], registered: bool) -> dict[str, Any]:
    snapshot = {
        "application_consents": _section(
            {"id": "g1", "source_name": "oauth2PermissionGrants", "service_principal_id": "client", "scope": "Mail.Send"}
        ),
        "service_principals": _section({"id": "own", "app_id": "own-app", "app_owner_organization_id": "own-tenant"}, *extra),
    }
    if registered:
        snapshot["applications"] = _section({"id": "app", "app_id": "own-app"})
    return snapshot


def test_breach_rules_that_could_not_be_judged_are_not_assessed_in_the_framework_tables() -> None:
    short = _snapshot({"security": {"breachAudits": _audit(window_start="2026-11-26T00:00:00Z", covered_start="2026-11-26T00:00:00Z")}})
    unknown_rule = {
        "is_enabled": True, "user_id": "u", "rule_id": "r", "forwards_externally": True, "display_name": "Forward",
        "hide_from_user_state": "unknown",
    }
    cases = [
        ("breach.unverified_app_high_scope_consent", _grant_snapshot(registered=False), "own_tenant_unknown"),
        ("breach.unverified_app_high_scope_consent", _grant_snapshot(registered=True), "client_state_unknown"),
        (CA_RULE, _ca_snapshot(_ca_policy(None, excludeUsers=["user-1"])), "modified_time_unavailable"),
        ("breach.inbox_rule_forward_and_hide", {"inbox_rule_objects": _section(unknown_rule)}, "hide_state_unknown"),
        ("breach.domain_added_recent", short, "audit_span_short:3"),
        ("breach.domain_federation_changed", short, "audit_span_short:3"),
    ]
    collectors = (
        "app_consent", "app_credentials", "conditional_access", "domains_hybrid", "identity", "mailbox_forwarding", "security",
    )
    for rule_id, snapshot, reason in cases:
        row = _aligned_rule(rule_id, snapshot, *collectors)
        assert (row["status"], row["evaluated"], row.get("reason")) == ("not_assessed", False, reason), (rule_id, reason)


def test_an_incomplete_audit_read_is_not_described_as_read() -> None:
    span = {"window_start": "2026-06-02T00:00:00Z", "window_end": "2026-11-29T00:00:00Z", "days": 180}

    def line(complete: bool) -> str:
        block = {"signals": [{"id": "s", "status": "partial"}], "audit_span": {**span, "complete": complete}}
        return next(row for row in render_markdown_lines(block, inline=str) if row.startswith("Audit log"))

    assert line(False).startswith("Audit log requested, not read in full: ")
    assert line(True).startswith("Audit log read: ")


# --- stale accounts with no creation date ------------------------------------------------------------------------


def _accounts_snapshot(last_success: str | None) -> dict[str, Any]:
    kinds = {"member-1": "Member", "guest-1": "Guest", "admin-1": "Member"}
    return _snapshot(
        {
            "identity": {
                "users": {
                    "value": [
                        {"id": name, "userPrincipalName": f"{name}@example.com", "accountEnabled": True, "userType": kind,
                         "createdDateTime": None}
                        for name, kind in kinds.items()
                    ]
                },
                "userSignInActivity": {
                    "value": [{"id": name, "signInActivity": {"lastSuccessfulSignInDateTime": last_success}} for name in kinds]
                },
                "roleDefinitions": {"value": [{"id": GLOBAL_ADMIN, "displayName": "Global Administrator"}]},
                "roleAssignments": {"value": [{"id": "ra-1", "principalId": "admin-1", "roleDefinitionId": GLOBAL_ADMIN}]},
            },
            "identity_governance": {"roleAssignmentSchedules": {"value": []}, "roleEligibilitySchedules": {"value": []}},
        }
    )


STALE_RULES = {
    "identity.stale_enabled_account": "member-1",
    "identity.stale_guest": "guest-1",
    "identity.privileged_stale_account": "admin-1",
}


@pytest.mark.parametrize(("rule_id", "account"), sorted(STALE_RULES.items()))
def test_an_account_with_no_creation_date_is_judged_on_its_last_sign_in(rule_id: str, account: str) -> None:
    (finding,) = _by_rule(_accounts_snapshot("2020-01-01T00:00:00Z"), rule_id)
    assert finding["affected_objects"] == [f"{account}@example.com"]

    never = _accounts_snapshot(None)
    assert _by_rule(never, rule_id) == []
    assert rule_inputs_gap(rule_id, never) == "signin_activity_unavailable"


# --- the number of Global Administrators --------------------------------------------------------------------------


def _admins_snapshot(enabled: dict[str, bool], *, empty_group: bool = False) -> dict[str, Any]:
    holders = [*enabled, *(["group-1"] if empty_group else [])]
    identity: dict[str, Any] = {
        "users": {
            "value": [
                {"id": name, "userPrincipalName": f"{name}@example.com", "accountEnabled": state, "userType": "Member"}
                for name, state in enabled.items()
            ]
        },
        "groups": {"value": [{"id": "group-1", "displayName": "Admins", "isAssignableToRole": True}] if empty_group else []},
        "servicePrincipals": {"value": []},
        "roleDefinitions": {"value": [{"id": GLOBAL_ADMIN, "displayName": "Global Administrator"}]},
        "roleAssignments": {
            "value": [{"id": f"ra-{name}", "principalId": name, "roleDefinitionId": GLOBAL_ADMIN} for name in holders]
        },
    }
    if empty_group:
        identity["roleAssignableGroupMembers"] = {
            "value": [{"groupId": "group-1", "displayName": "Admins", "members": []}],
            "fanout": {"fanout_complete": True, "collection_truncated": False},
        }
        identity["roleAssignableGroupOwners"] = {"value": []}
    return _snapshot(
        {
            "identity": identity,
            "identity_governance": {"roleAssignmentSchedules": {"value": []}, "roleEligibilitySchedules": {"value": []}},
        }
    )


def test_a_disabled_global_administrator_does_not_count_towards_the_minimum() -> None:
    (finding,) = _by_rule(_admins_snapshot({"ga-1": True, "ga-2": False}), "identity.global_admin_singleton")

    assert all(row["observed"] == 1 and row["breached"] for row in finding["framework_thresholds"])
    assert finding["returned_value"]["principal_ids"] == ["ga-1", "ga-2"]
    assert "not counted: 1." in finding["description"]


@pytest.mark.parametrize(("accounts", "finding", "gap"), [
    ({"ga-1": True, "ga-2": None}, False, "admin_set_unknown:global_admin_account_state_unknown"),
    ({"ga-1": True, "ga-2": True, "ga-3": None}, False, None),
    ({"ga-1": None, "ga-2": False}, True, None),
])
def test_an_unknown_account_state_never_makes_up_the_administrator_minimum(accounts, finding, gap) -> None:
    snapshot = _admins_snapshot(accounts)

    assert bool(_by_rule(snapshot, "identity.global_admin_singleton")) is finding
    assert rule_inputs_gap("identity.global_admin_singleton", snapshot) == gap


def test_no_global_administrator_at_all_is_a_finding() -> None:
    (finding,) = _by_rule(_admins_snapshot({}), "identity.global_admin_singleton")

    assert finding["title"] == "No enabled Global Administrator observed"
    assert finding["affected_objects"] and finding["evidence_refs"]


def test_a_role_holding_group_with_no_standing_members_leaves_the_count_unknown() -> None:
    snapshot = _admins_snapshot({}, empty_group=True)

    assert _by_rule(snapshot, "identity.global_admin_singleton") == []
    for rule_id in ("identity.global_admin_singleton", "identity.global_admin_sprawl"):
        assert rule_inputs_gap(rule_id, snapshot) == "admin_set_unknown:group_eligible_members_not_collected"


# --- administrator MFA ---------------------------------------------------------------------------------------------


def test_an_unknown_phishing_resistant_verdict_is_reported_and_never_passes() -> None:
    roles = sorted(SCUBA_PRIVILEGED_ROLES)
    split = [
        [GLOBAL_ADMIN, *(role for role in roles[::2] if role not in {GLOBAL_ADMIN, EXCHANGE_ADMIN})],
        [EXCHANGE_ADMIN, *(role for role in roles[1::2] if role not in {GLOBAL_ADMIN, EXCHANGE_ADMIN})],
    ]

    def policy(name: str, users: dict[str, Any], grant: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": name,
            "displayName": name,
            "state": "enabled",
            "conditions": {"users": users, "applications": {"includeApplications": ["All"]}, "clientAppTypes": ["all"]},
            "grantControls": {"operator": "OR", **grant},
        }

    resistant = {"authenticationStrength": {"id": "00000000-0000-0000-0000-000000000004", "displayName": "Phishing-resistant MFA"}}
    held = {"admin-1": frozenset({GLOBAL_ADMIN}), "admin-2": frozenset({EXCHANGE_ADMIN})}
    verdict = evaluate_administrator_mfa(
        policies=Evidence(
            "collected",
            (
                policy("everyone", {"includeUsers": ["All"]}, {"builtInControls": ["mfa"]}),
                *(
                    policy(f"resistant-{index}", {"includeRoles": included, "excludeGroups": ["unread-group"]}, resistant)
                    for index, included in enumerate(split)
                ),
            ),
        ),
        security_defaults=Evidence("collected", ({"id": "defaults", "isEnabled": False},)),
        authentication_strengths=Evidence("collected", ()),
        lookups={"user": {}, "group": {}, "role": {}},
        admin_scope=AdminScope(
            complete=True,
            privileged_role_ids=frozenset({GLOBAL_ADMIN, EXCHANGE_ADMIN}),
            held_role_ids=frozenset({GLOBAL_ADMIN, EXCHANGE_ADMIN}),
            admin_principal_ids=frozenset(held),
            guest_admin_count=0,
            principal_roles=held,
        ),
    )
    assert (verdict["verdict"], verdict["phishing_resistant_verdict"]) == ("enforced", "unknown")
    record = {"kind": "identity_control_verdict", "key": "identity_control_verdict:administrator_mfa", "id": "administrator_mfa", **verdict}
    snapshot = {"identity_control_verdicts": _section(record)}

    (finding,) = _by_rule(snapshot, "ca.enforcement_unverified")
    assert finding["returned_value"]["reasons"] == ["phishing_resistant_verdict_unknown"]
    row = _aligned_rule("ca.admin_phishing_resistant_mfa_not_enforced", snapshot, "conditional_access")
    assert (row["status"], row.get("reason")) == ("not_assessed", "verdict_unknown:administrator_mfa")


def test_an_unknown_role_list_verdict_is_reported_and_never_passes() -> None:
    record = {
        "kind": "identity_control_verdict", "key": "identity_control_verdict:administrator_mfa", "id": "administrator_mfa",
        "control": "administrator_mfa", "verdict": "enforced", "role_catalog_verdict": "unknown",
        "phishing_resistant_verdict": "enforced", "phishing_resistant_role_catalog_verdict": "enforced",
    }
    snapshot = {"identity_control_verdicts": _section(record)}

    (finding,) = _by_rule(snapshot, "ca.enforcement_unverified")
    assert finding["returned_value"]["reasons"] == ["role_catalog_verdict_unknown"]
    assert _aligned_rule("ca.admin_mfa_role_set_incomplete", snapshot, "conditional_access")["status"] == "not_assessed"
    assert _aligned_rule("ca.admin_phishing_resistant_mfa_not_enforced", snapshot, "conditional_access")["status"] == "pass"


# --- the finalised report pack ---------------------------------------------------------------------------------------


def test_finalising_a_run_in_which_no_collector_finished_keeps_the_blocked_grade(tmp_path: Path) -> None:
    writer = AuditWriter(tmp_path, tenant_name="example", run_name="blocked")
    writer.write_summary({"name": "identity", "status": "failed", "error_class": "insufficient_permissions"})
    writer.write_report_pack(
        build_report_pack(
            tenant_name="example",
            overall_status="partial",
            findings=[],
            evidence_paths=["summary.json"],
            coverage_ledger=[{"collector": "identity", "coverage_status": "blocked_permission"}],
        )
    )
    writer.write_bundle({"collectors": ["identity"], "overall_status": "partial"})

    pack = json.loads((writer.run_dir / "reports" / "report-pack.json").read_text(encoding="utf-8"))
    assert pack["summary"]["coverage_gap_count"] >= 1
    assert pack["auditor_score"]["grade"] == "blocked"


# --- waivers ------------------------------------------------------------------------------------------------------------


def test_waiving_evidence_google_did_not_return_does_not_pass_the_rules_it_blocks() -> None:
    waived = {
        "id": "google.evidence_unknown:user_login_time",
        "rule_id": "google.evidence_unknown",
        "status": "accepted_risk",
        "returned_value": {"check": "user_login_time", "rules_not_evaluated": ["google.stale_user"]},
    }
    snapshot = {"snapshot": {"platform": "google_workspace", "truncated_sections": [], "two_step_policy_status": "enforcing"},
                "google_users": {"records": [{"primary_email": "user@example.com"}]}}

    row = _aligned_rule("google.stale_user", snapshot, "google_directory", findings=[waived])

    assert (row["status"], row.get("reason")) == ("not_assessed", "evidence_not_returned:user_login_time")


def test_a_waiver_with_an_unknown_field_is_refused_and_named(tmp_path: Path) -> None:
    accountable = {"rule_id": "r1", "owner": "owner@example.com", "reason": "Accepted", "expires_on": "2099-01-01"}
    path = tmp_path / "waivers.json"

    path.write_text(json.dumps([{**accountable, "findng_id": "f1"}]), encoding="utf-8")
    with pytest.raises(WaiverFileError, match="unknown field 'findng_id'"):
        load_waivers(path)

    path.write_text(json.dumps([{**accountable, "notes": "Reviewed in November"}]), encoding="utf-8")
    assert load_waivers(path, warn=False)[0]["notes"] == "Reviewed in November"


# --- detection coverage ---------------------------------------------------------------------------------------------------


def test_the_defender_signal_reads_the_licences_the_run_collected() -> None:
    licensing = {
        "subscribedSkus": {
            "value": [
                {
                    "skuId": "sku-1",
                    "capabilityStatus": "Enabled",
                    "servicePlans": [{"servicePlanName": "WINDEFATP", "provisioningStatus": "Success"}],
                }
            ]
        }
    }

    snapshot = _snapshot({"defender": {"securityAlerts": {"value": []}}, "licensing": licensing})

    signals = {row["name"]: row for row in snapshot["detection_signal_objects"]["records"]}
    assert (signals["defender_alert_api"]["status"], signals["defender_alert_api"]["reason"]) == ("on", "defender_service_plan_present")
    assert not (_snapshot({"licensing": licensing}).get("detection_signal_objects") or {}).get("records")
