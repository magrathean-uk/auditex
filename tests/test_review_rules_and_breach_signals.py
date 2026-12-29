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
from azure_tenant_audit.rule_parameters import rule_parameter_gap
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

    thresholds = [(row["framework"], row["minimum"], row["observed"], row["breached"] is True)
                  for row in finding["framework_thresholds"]]
    assert sorted(thresholds) == [("cis_m365_v7", 2, 1, True), ("cisa_scuba", 2, 1, True)]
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
    assert finding["returned_value"]["reasons"] == [
        "phishing_resistant_verdict_unknown", "administrator_exclusion_unresolved",
    ]
    assert verdict["undecided_reasons"] == {"phishing_resistant_verdict": ["administrator_exclusion_unresolved"]}
    assert "excludes a group whose members were not read" in finding["description"]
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


def test_an_unverifiable_strength_on_the_role_list_is_named() -> None:
    policy = {
        "id": "p", "displayName": "p", "state": "enabled",
        "conditions": {"users": {"includeUsers": ["All"]}, "applications": {"includeApplications": ["All"]},
                       "clientAppTypes": ["all"]},
    }
    unrated = {**policy, "grantControls": {"operator": "OR", "authenticationStrength": {"id": "unread-strength"}}}
    held = {**policy, "id": "held", "conditions": {**policy["conditions"], "users": {"includeRoles": [GLOBAL_ADMIN]}},
            "grantControls": {"operator": "OR", "builtInControls": ["mfa"]}}
    verdict = evaluate_administrator_mfa(
        policies=Evidence("collected", (unrated, held)),
        security_defaults=Evidence("collected", ({"id": "defaults", "isEnabled": False},)),
        authentication_strengths=Evidence("collected", ()),
        lookups={"user": {}, "group": {}, "role": {}},
        admin_scope=AdminScope(
            complete=True, privileged_role_ids=frozenset({GLOBAL_ADMIN}), held_role_ids=frozenset({GLOBAL_ADMIN}),
            admin_principal_ids=frozenset({"admin-1"}), guest_admin_count=0,
            principal_roles={"admin-1": frozenset({GLOBAL_ADMIN})},
        ),
    )

    assert (verdict["verdict"], verdict["role_catalog_verdict"]) == ("enforced", "unknown")
    assert verdict["undecided_reasons"]["role_catalog_verdict"] == ["authentication_strength_unverified"]


# --- application consent -------------------------------------------------------------------------------------------

GRAPH = "00000003-0000-0000-c000-000000000000"
MAIL_READ = "810c84a8-4a9e-49e6-bf7d-12d183f40d01"
CONSENT = "app_consent.high_privilege"


def _consent_snapshot(
    *, scope: str = "User.Read", resource: str = GRAPH, assignments: Any = (), owner: str = "own-tenant", owners: Any = ("o-1",)
) -> dict[str, Any]:
    return _snapshot(
        {
            "app_consent": {
                "servicePrincipals": {
                    "value": [
                        {"id": "sp-app", "displayName": "Payroll", "appId": "app-1", "appOwnerOrganizationId": owner},
                        {"id": "sp-resource", "displayName": "Resource", "appId": resource},
                    ]
                },
                "oauth2PermissionGrants": {
                    "value": [{"id": "g-1", "clientId": "sp-app", "resourceId": "sp-resource", "scope": scope}]
                },
                "servicePrincipalOwners": {
                    "value": [] if owners is None else [{"servicePrincipalId": "sp-app", "owners": [{"id": o} for o in owners]}]
                },
                "servicePrincipalAppRoleAssignments": {
                    "value": [{"servicePrincipalId": "sp-resource", "assignments": list(assignments)}]
                },
            }
        }
    )


def _app_role(role_id: str, name: str | None = None, **fields: Any) -> dict[str, Any]:
    named = {"appRoleValue": name} if name else {}
    return {"id": f"a-{role_id}", "appRoleId": role_id, "principalId": "sp-app", "principalDisplayName": "Payroll",
            "principalType": "ServicePrincipal", "resourceId": "sp-resource", **named, **fields}


def test_application_permissions_raise_one_finding_per_application() -> None:
    snapshot = _consent_snapshot(assignments=[
        _app_role(MAIL_READ, "Mail.Read"),
        _app_role("9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8"),  # known by its id: RoleManagement.ReadWrite.Directory
        _app_role("role-3", "User.Read.All"),
    ])

    (finding,) = _by_rule(snapshot, CONSENT)

    assert finding["id"] == "app_consent:sp-app:application_permissions"
    assert finding["severity"] == "high" and finding["affected_objects"] == ["Payroll"]
    assert finding["returned_value"] == ["Mail.Read", "RoleManagement.ReadWrite.Directory"]
    assert len(finding["evidence_refs"]) == 2


@pytest.mark.parametrize(("assignment", "owner"), [
    (_app_role(MAIL_READ, "Mail.Read"), "f8cdef31-a31e-4b4a-93e4-5f571e91255a"),  # one of Microsoft's own applications
    (_app_role("role-3", "User.Read.All"), "own-tenant"),
    (_app_role(MAIL_READ, "Mail.Read", principalType="User"), "own-tenant"),
    (_app_role("00000000-0000-0000-0000-000000000000"), "own-tenant"),
])
def test_a_role_grant_that_is_not_a_risk_raises_nothing_and_passes(assignment: dict[str, Any], owner: str) -> None:
    snapshot = _consent_snapshot(assignments=[assignment], owner=owner)

    assert _by_rule(snapshot, CONSENT) == []
    assert _aligned_rule(CONSENT, snapshot, "app_consent")["status"] == "pass"


def test_an_unnamed_application_permission_or_an_unread_owner_list_is_not_a_pass() -> None:
    unnamed = _consent_snapshot(assignments=[_app_role("role-unknown")])
    assert _by_rule(unnamed, CONSENT) == []
    assert _aligned_rule(CONSENT, unnamed, "app_consent")["reason"] == "application_permission_not_identified"
    assert _aligned_rule(CONSENT, _consent_snapshot(owners=None), "app_consent")["reason"] == "consent_client_owners_not_read"


def test_every_delegated_permission_rated_high_or_critical_is_reported() -> None:
    classification = json.loads(Path("configs/risky-delegated-permissions.json").read_text(encoding="utf-8"))
    for app_id, resource in classification["resources"].items():
        rated = {row["Name"] for row in classification["permissions"][resource]["Delegated"].values()
                 if row["RiskLevel"] in {"High", "Critical"}}
        if not rated:
            continue
        (finding,) = _by_rule(_consent_snapshot(scope=" ".join(sorted(rated)), resource=app_id), CONSENT)
        assert set(finding["returned_value"]) == rated, resource


def test_a_scope_rated_on_one_resource_is_not_a_risk_on_another() -> None:
    assert _by_rule(_consent_snapshot(scope="user_impersonation", resource="in-house-api"), CONSENT) == []


# --- settings that were not read, or not judged in full ---------------------------------------------------------------


@pytest.mark.parametrize(("value", "status", "reason"), [
    ("everyone", "fail", None),
    ("adminsGuestInvitersAndAllMembers", "fail", None),
    (" everyone ", "fail", None),
    ("adminsAndGuestInviters", "pass", None),
    ("none", "pass", None),
    (None, "not_assessed", "guest_invite_setting_not_read"),
    ("unknownFutureValue", "not_assessed", "guest_invite_setting_not_read"),
])
def test_guest_invitations_pass_only_for_a_known_limited_setting(value: str | None, status: str, reason: str | None) -> None:
    rule = "external_identity.broad_guest_invite_policy"
    snapshot = _snapshot({"external_identity": {"authorizationPolicy": {"id": "policy", "allowInvitesFrom": value}}})

    # Without the finding's own framework mappings, so that only the control of this test is listed.
    findings = [{key: row[key] for key in ("id", "rule_id", "status")} for row in _by_rule(snapshot, rule)]
    row = _aligned_rule(rule, snapshot, "external_identity", findings=findings)

    assert (row["status"], row.get("reason")) == (status, reason)


@pytest.mark.parametrize("rows", [[], [{"id": "s-1", "currentScore": None, "maxScore": 100}], [{"id": "s-1", "currentScore": 0, "maxScore": 0}],
                                  [{"id": "s-1", "currentScore": "INF", "maxScore": 100}], [{"id": "s-1", "currentScore": "NaN", "maxScore": 100}],
                                  [{"id": "s-1", "currentScore": 500, "maxScore": 100}], [{"id": "s-1", "currentScore": -5, "maxScore": 100}]])
def test_a_secure_score_that_was_not_returned_is_not_a_pass(rows: list[dict[str, Any]]) -> None:
    row = _aligned_rule("secure_score.low_overall", _snapshot({"defender": {"secureScores": {"value": rows}}}), "defender")

    assert (row["status"], row["reason"]) == ("not_assessed", "secure_score_not_returned")


@pytest.mark.parametrize("score", [None, -5, 500])
def test_an_older_secure_score_does_not_stand_in_for_an_unusable_newest_one(score: float | None) -> None:
    rows = [{"id": "s-1", "createdDateTime": "2026-10-01T00:00:00Z", "currentScore": 80, "maxScore": 100},
            {"id": "s-2", "createdDateTime": "2026-12-24T00:00:00Z", "currentScore": score, "maxScore": 100}]
    row = _aligned_rule("secure_score.low_overall", _snapshot({"defender": {"secureScores": {"value": rows}}}), "defender")

    assert (row["status"], row["reason"]) == ("not_assessed", "secure_score_not_returned")


@pytest.mark.parametrize("enabled", [False, True, None])
def test_only_a_disabled_global_administrator_is_left_out_of_the_registration_finding(enabled: bool | None) -> None:
    snapshot = _snapshot(
        {
            "identity": {
                "users": {"value": [{"id": "ga-1", "userPrincipalName": "ga-1@example.com", "accountEnabled": enabled}]},
                "roleDefinitions": {"value": [{"id": GLOBAL_ADMIN, "displayName": "Global Administrator"}]},
                "roleAssignments": {"value": [{"id": "ra-1", "principalId": "ga-1", "roleDefinitionId": GLOBAL_ADMIN}]},
            },
            "auth_methods": {"userRegistrationDetails": {"value": [{"id": "ga-1", "isMfaRegistered": False}]}},
        }
    )

    assert bool(_by_rule(snapshot, "identity.global_admin_mfa_not_registered")) is (enabled is not False)


# --- standing privilege ----------------------------------------------------------------------------------------------

STANDING = "identity_governance.standing_privilege_only"


def _schedule(principal: str, expiration: str | None = "noExpiration", *, role: str = GLOBAL_ADMIN, **fields: Any) -> dict[str, Any]:
    info = {"scheduleInfo": {"expiration": {"type": expiration}}} if expiration else {}
    return {"id": f"s-{principal}", "principalId": principal, "roleDefinitionId": role, "directoryScopeId": "/",
            "assignmentType": "Assigned", **info, **fields}


def _standing_snapshot(*schedules: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
    payloads = {
        "identity": {
            "users": {"value": [{"id": name, "userPrincipalName": f"{name}@example.com"} for name in ("ga-1", "bg-1")]},
            "servicePrincipals": {"value": [{"id": "sp-1", "displayName": "Automation"}]},
        },
        "conditional_access": {"conditionalAccessPolicies": {"value": [_ca_policy()]}},
        "identity_governance": {
            "roleAssignmentSchedules": {"value": list(schedules)},
            "roleEligibilitySchedules": {"value": [_schedule("someone", role="reader-role")]},
        },
    }
    return _snapshot(payloads, **kwargs)


def test_a_permanent_privileged_role_is_reported_beside_an_eligible_assignment() -> None:
    snapshot = _standing_snapshot(_schedule("ga-1"), _schedule("bg-1"), break_glass_accounts=["bg-1"])

    (finding,) = _by_rule(snapshot, STANDING)

    assert finding["affected_objects"] == ["ga-1@example.com"]
    assert finding["returned_value"]["permanent_assignments"] == [
        {"role": "Global Administrator", "principal_id": "ga-1", "principal": "ga-1@example.com"}
    ]


@pytest.mark.parametrize("schedule", [
    _schedule("ga-1", "afterDateTime"),
    _schedule("ga-1", "noExpiration", assignmentType="Activated"),
    _schedule("ga-1", role="reader-role"),
    _schedule("ga-1", directoryScopeId="/administrativeUnits/unit-1"),
    _schedule("sp-1"),
])
def test_a_role_that_is_not_a_standing_privilege_passes(schedule: dict[str, Any]) -> None:
    snapshot = _standing_snapshot(schedule)

    assert _by_rule(snapshot, STANDING) == []
    assert _aligned_rule(STANDING, snapshot, "identity_governance")["status"] == "pass"


@pytest.mark.parametrize(("schedules", "reason"), [
    ([], "role_assignment_schedules_not_returned"),
    ([_schedule("ga-1", None)], "role_assignment_end_date_not_read"),
    ([_schedule("")], "role_assignment_schedule_incomplete"),
])
def test_an_unreadable_role_schedule_is_not_a_pass(schedules: list[dict[str, Any]], reason: str) -> None:
    snapshot = _standing_snapshot(*schedules)

    assert _by_rule(snapshot, STANDING) == []
    assert _aligned_rule(STANDING, snapshot, "identity_governance")["reason"] == reason


def test_a_longer_emergency_access_list_does_not_resolve_a_standing_privilege_finding() -> None:
    before, after = {"break_glass_accounts": []}, {"break_glass_accounts": ["ga-1"]}

    assert rule_parameter_gap(STANDING, before, after) == "rule_parameters_changed:break_glass_accounts"


# --- mail flow -------------------------------------------------------------------------------------------------------

REDIRECT = "exchange.transport_external_redirect"
FORWARDING = "exchange.remote_domain_auto_forward_enabled"


def _transport_rule(**fields: Any) -> dict[str, Any]:
    return {"Name": "Copy", "State": "Enabled", "Mode": "Enforce", "RedirectMessageTo": None, "BlindCopyTo": None,
            "CopyTo": None, "AddToRecipients": None, **fields}


def _exchange_snapshot(rule: dict[str, Any], domain: str | None = "example.com") -> dict[str, Any]:
    return _snapshot({"exchange_policy": {
        "acceptedDomains": {"value": [{"Name": "Default", "DomainName": domain}]},
        "transportRules": {"value": [rule]},
    }})


def test_a_rule_that_only_adds_an_outside_recipient_is_an_external_redirect() -> None:
    (finding,) = _by_rule(_exchange_snapshot(_transport_rule(AddToRecipients=["drop@outside.example"])), REDIRECT)

    assert finding["severity"] == "critical" and finding["returned_value"] == ["drop@outside.example"]


@pytest.mark.parametrize(("fields", "domain", "reason"), [
    ({}, "example.com", None),
    ({"AddToRecipients": ["box@example.com"]}, "example.com", None),
    ({"AddToRecipients": ["Outside Contact"], "State": "Disabled"}, "example.com", None),
    ({"AddToRecipients": ["Outside Contact"]}, "example.com", "transport_rule_recipient_without_address"),
    ({"AddToRecipients": {"Address": "drop@outside.example"}}, "example.com", "transport_rule_recipients_not_returned"),
    ({"CopyTo": ["drop@outside.example"]}, None, "accepted_domain_names_not_returned"),
    ({"CopyTo": ["drop@outside.example"], "Mode": "Later"}, "example.com", "transport_rule_state_not_recognised"),
])
def test_a_transport_rule_passes_only_when_every_recipient_was_read(fields: Any, domain: str | None, reason: str | None) -> None:
    snapshot = _exchange_snapshot(_transport_rule(**fields), domain)

    assert _by_rule(snapshot, REDIRECT) == []
    row = _aligned_rule(REDIRECT, snapshot, "exchange_policy")
    assert (row["status"], row.get("reason")) == ("not_assessed" if reason else "pass", reason)


def test_a_bundle_without_the_added_recipients_is_not_assessed() -> None:
    rule = _transport_rule()
    del rule["AddToRecipients"]

    assert rule_inputs_gap(REDIRECT, _exchange_snapshot(rule)) == "transport_rule_recipients_not_returned"


@pytest.mark.parametrize(("rows", "reason"), [
    ([{"Name": "Default", "AutoForwardEnabled": False}], None),
    ([{"Name": "Default", "AutoForwardEnabled": False}, {"Name": "Partner", "AutoForwardEnabled": None}],
     "remote_domain_auto_forward_not_returned"),
    ([{"Name": "Default", "AutoForwardEnabled": {"value": True}}], "remote_domain_auto_forward_not_returned"),
    ([], "remote_domains_not_returned"),
])
def test_remote_domains_pass_only_when_every_forwarding_flag_was_read(rows: list[dict[str, Any]], reason: str | None) -> None:
    snapshot = _snapshot({"exchange_policy": {"remoteDomains": {"value": rows}}})

    assert _by_rule(snapshot, FORWARDING) == []
    assert rule_inputs_gap(FORWARDING, snapshot) == reason


# --- cross-tenant access -----------------------------------------------------------------------------------------------

INBOUND = "cross_tenant_access.default_b2b_collaboration_inbound_open"
PARTNER_MFA = "cross_tenant_access.partner_inbound_no_mfa"
EVERYONE = {"applications": {"access_type": "blocked", "targets": ["AllApplications"]}}


@pytest.mark.parametrize(("fields", "status", "reason"), [
    ({"b2b_collaboration_inbound_access": "blocked", "b2b_collaboration_inbound_access_scope": EVERYONE}, "pass", None),
    ({"b2b_collaboration_inbound_access": "allowed"}, "fail", None),
    ({"b2b_collaboration_inbound_access": "scoped"}, "not_assessed", "cross_tenant_access_scoped"),
    ({"b2b_collaboration_inbound_access": "unknown"}, "not_assessed", "cross_tenant_access_not_read"),
    ({"b2b_collaboration_inbound_access": None}, "not_assessed", "cross_tenant_access_not_read"),
    # A bundle from before the targets were kept: the block may have covered one application.
    ({"b2b_collaboration_inbound_access": "blocked"}, "not_assessed", "cross_tenant_access_targets_not_recorded"),
])
def test_a_default_cross_tenant_block_passes_only_for_everyone(fields: dict[str, Any], status: str, reason: str | None) -> None:
    snapshot = _snapshot({"cross_tenant_access": {"defaultPolicy": {"value": [fields]}}})

    row = _aligned_rule(INBOUND, snapshot, "cross_tenant_access", findings=_by_rule(snapshot, INBOUND))

    assert (row["status"], row.get("reason")) == (status, reason)


def test_a_partner_with_scoped_direct_connect_and_no_mfa_trust_is_reported() -> None:
    partner = {"tenant_id": PRINCIPAL, "b2b_direct_connect_inbound_access": "scoped", "inbound_trust_mfa_accepted": False}
    snapshot = _snapshot({"cross_tenant_access": {"partnerConfigurations": {"value": [partner]}}})
    assert [row["affected_objects"] for row in _by_rule(snapshot, PARTNER_MFA)] == [[PRINCIPAL]]

    unread = _snapshot({"cross_tenant_access": {"partnerConfigurations": {
        "value": [{**partner, "b2b_direct_connect_inbound_access": "unknown"}]}}})
    assert _by_rule(unread, PARTNER_MFA) == []
    assert rule_inputs_gap(PARTNER_MFA, unread) == "cross_tenant_access_not_read"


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
