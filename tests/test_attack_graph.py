from __future__ import annotations

import copy
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from azure_tenant_audit import attack_graph
from azure_tenant_audit.attack_graph import analyze_attack_graph, build_attack_graph
from azure_tenant_audit.baselines import build_baseline_alignment, rule_inputs_gap
from azure_tenant_audit.cli import run_offline
from azure_tenant_audit.findings import build_findings, build_report_pack
from azure_tenant_audit.normalize import build_normalized_snapshot

REPO_ROOT = Path(__file__).resolve().parents[1]
KNOWN_BAD = REPO_ROOT / "examples" / "sample_audit_bundle" / "known_bad_result.json"
DEMO_TENANT = Path(__file__).resolve().parents[1] / "examples" / "demo_tenant" / "demo_tenant.json"

GA = "62e90394-69f5-4237-9190-012177145e10"
PRA = "e8611ab8-c189-46e8-94e1-60213ab1f814"
GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000"
ROLE_MANAGEMENT_RW = "9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8"


def _user(user_id: str, upn: str, user_type: str = "Member") -> dict[str, Any]:
    return {"id": user_id, "displayName": upn.split("@")[0], "userPrincipalName": upn, "userType": user_type, "accountEnabled": True}


def _payloads() -> dict[str, Any]:
    return {
        "identity": {
            "users": {
                "value": [
                    _user("u-admin", "admin@contoso.example"),
                    _user("u-owner", "owner@contoso.example"),
                    _user("u-nested", "nested@contoso.example"),
                    _user("u-eligible", "eligible@contoso.example"),
                    _user("u-plain", "plain@contoso.example"),
                ]
            },
            "groups": {
                "value": [
                    {"id": "g-ra", "displayName": "Tier0 Admins", "isAssignableToRole": True},
                    {"id": "g-outer", "displayName": "Ops Leads"},
                ]
            },
            "servicePrincipals": {
                "value": [
                    {"id": "sp-app", "displayName": "Payroll Export", "appId": "app-payroll"},
                    {"id": "sp-graph", "displayName": "Microsoft Graph", "appId": GRAPH_APP_ID},
                ]
            },
            "roleDefinitions": {
                "value": [
                    {"id": GA, "displayName": "Global Administrator"},
                    {"id": PRA, "displayName": "Privileged Role Administrator"},
                ]
            },
            "roleAssignments": {
                "value": [
                    {"id": "ra-admin", "principalId": "u-admin", "roleDefinitionId": GA},
                    {"id": "ra-group", "principalId": "g-ra", "roleDefinitionId": GA},
                ]
            },
            "roleAssignableGroupMembers": {
                "value": [
                    {"groupId": "g-ra", "displayName": "Tier0 Admins", "members": [{"@odata.type": "#microsoft.graph.group", "id": "g-outer", "displayName": "Ops Leads"}]},
                    {"groupId": "g-outer", "displayName": "Ops Leads", "members": [{"@odata.type": "#microsoft.graph.user", "id": "u-nested", "displayName": "nested"}]},
                ]
            },
        },
        "app_consent": {
            "servicePrincipals": {"value": [{"id": "sp-app", "displayName": "Payroll Export", "appId": "app-payroll"}]},
            "servicePrincipalOwners": {
                "value": [
                    {
                        "servicePrincipalId": "sp-app",
                        "displayName": "Payroll Export",
                        "owners": [{"@odata.type": "#microsoft.graph.user", "id": "u-owner", "displayName": "owner"}],
                    }
                ]
            },
            "servicePrincipalAppRoleAssignments": {
                "value": [
                    {
                        "servicePrincipalId": "sp-graph",
                        "displayName": "Microsoft Graph",
                        "assignments": [
                            {
                                "id": "assign-rm",
                                "appRoleId": ROLE_MANAGEMENT_RW,
                                "principalId": "sp-app",
                                "principalDisplayName": "Payroll Export",
                                "principalType": "ServicePrincipal",
                                "resourceId": "sp-graph",
                            }
                        ],
                    }
                ]
            },
        },
        "identity_governance": {
            "roleEligibilitySchedules": {
                "value": [{"id": "elig-1", "principalId": "u-eligible", "roleDefinitionId": PRA, "memberType": "Direct"}]
            }
        },
        "auth_methods": {
            "userRegistrationDetails": {
                "value": [
                    {"id": "u-owner", "userPrincipalName": "owner@contoso.example", "isMfaRegistered": True},
                    {"id": "u-eligible", "userPrincipalName": "eligible@contoso.example", "isMfaRegistered": False},
                ]
            }
        },
    }


def _snapshot(payloads: dict[str, Any] | None = None) -> dict[str, Any]:
    return build_normalized_snapshot(tenant_name="contoso", run_id="run-1", collector_payloads=_payloads() if payloads is None else payloads)


def _path_from(analysis: dict[str, Any], source_label: str) -> dict[str, Any] | None:
    return next((path for path in analysis["paths"] if path["source"] == source_label), None)


def test_app_owner_path_to_role_management_permission() -> None:
    analysis = analyze_attack_graph(_snapshot())
    path = _path_from(analysis, "owner@contoso.example")

    assert path is not None
    assert path["target"] == "Microsoft Graph RoleManagement.ReadWrite.Directory"
    assert [hop["edge"] for hop in path["hops"]] == ["owns", "has_app_role"]
    assert path["techniques"] == ["T1098.001", "T1098.003"]
    assert [(item["from"], item["to"], item["edge"]) for item in path["breakpoints"]] == [
        ("owner@contoso.example", "Payroll Export", "owns"),
        ("Payroll Export", "Microsoft Graph RoleManagement.ReadWrite.Directory", "has_app_role"),
    ]
    assert path["severity"] == "critical"
    assert path["finding_id"] == path["id"]
    # Compatibility shape used by the explorer, demo, and Markdown report.
    assert path["chain"] == ["owns", "has_app_role"]
    assert all({"stage", "title", "severity", "finding_id"} <= set(stage) for stage in path["findings"])
    assert path["findings"][0]["title"] == "owner@contoso.example → Payroll Export"


def test_nested_group_into_role_assignable_group_reaches_global_admin() -> None:
    payloads = _payloads()
    payloads["identity"]["users"]["value"].append(_user("u-opsowner", "opsowner@contoso.example"))
    payloads["identity"]["roleAssignableGroupOwners"] = {
        "value": [{"groupId": "g-outer", "owners": [{"@odata.type": "#microsoft.graph.user", "id": "u-opsowner"}]}]
    }
    analysis = analyze_attack_graph(_snapshot(payloads))
    path = _path_from(analysis, "opsowner@contoso.example")

    assert path is not None
    assert path["target"] == "Global Administrator"
    assert [(hop["from"], hop["to"], hop["edge"]) for hop in path["hops"]] == [
        ("opsowner@contoso.example", "Ops Leads", "owns_group"),
        ("Ops Leads", "Tier0 Admins", "member_of"),
        ("Tier0 Admins", "Global Administrator", "has_role"),
    ]
    assert len(path["breakpoints"]) == 3
    assert analysis["summary"]["tier0_principals"] >= 2  # u-admin and the role-assignable group
    # The nested member holds the role through the group: an administrator, not a foothold.
    assert _path_from(analysis, "nested@contoso.example") is None


def test_pim_eligible_assignment_is_marked_and_no_mfa_entry_hop_is_added() -> None:
    analysis = analyze_attack_graph(_snapshot())
    path = _path_from(analysis, "eligible@contoso.example")

    assert path is not None
    assert path["eligible"] is True
    assert path["foothold"] == "no_mfa"
    assert path["hops"][0]["edge"] == "no_mfa"
    assert path["hops"][0]["technique"] == "T1078.004"
    role_hop = path["hops"][-1]
    assert role_hop["edge"] == "has_role" and role_hop["eligible"] is True
    assert role_hop["evidence_ref"]["artifact_path"] == "normalized/governance_objects.json"
    assert "PIM-eligible" in path["summary"]
    assert path["hop_count"] == 1
    assert path["classification"] == "conditional_hypothesis"
    assert path["execution_verified"] is False
    assert path["hops"][0]["basis"] == "registration_report"
    assert any("effective sign-in protection" in item for item in path["unmet_preconditions"])
    assert any("PIM activation" in item for item in path["unmet_preconditions"])
    assert "can reach" not in path["summary"]
    assert path["hops"][0]["from"] == "MFA registration report"


def test_mfa_registration_gap_does_not_increase_score_as_if_sign_in_protection_were_absent() -> None:
    payloads = _payloads()
    registered = _path_from(analyze_attack_graph(_snapshot(payloads)), "owner@contoso.example")
    payloads["auth_methods"]["userRegistrationDetails"]["value"][0]["isMfaRegistered"] = False
    absent = _path_from(analyze_attack_graph(_snapshot(payloads)), "owner@contoso.example")

    assert absent is not None and registered is not None
    assert absent["risk_score"] == registered["risk_score"]
    assert absent["classification"] == registered["classification"] == "conditional_hypothesis"


def test_no_path_when_owner_removed() -> None:
    payloads = _payloads()
    payloads["app_consent"]["servicePrincipalOwners"]["value"] = []
    analysis = analyze_attack_graph(_snapshot(payloads))

    assert _path_from(analysis, "owner@contoso.example") is None
    assert not any(path["target"].endswith("RoleManagement.ReadWrite.Directory") for path in analysis["paths"])


def test_privileged_principals_are_not_footholds() -> None:
    analysis = analyze_attack_graph(_snapshot())

    assert _path_from(analysis, "admin@contoso.example") is None
    assert _path_from(analysis, "plain@contoso.example") is None


def test_depth_bound() -> None:
    payloads = _payloads()
    chain = [f"g-{index}" for index in range(6)]
    payloads["identity"]["groups"]["value"].extend({"id": group_id, "displayName": group_id} for group_id in chain)
    members = payloads["identity"]["roleAssignableGroupMembers"]["value"]
    members.append({"groupId": "g-ra", "members": [{"@odata.type": "#microsoft.graph.group", "id": chain[0]}]})
    for parent, child in zip(chain, chain[1:], strict=False):
        members.append({"groupId": parent, "members": [{"@odata.type": "#microsoft.graph.group", "id": child}]})
    payloads["identity"]["users"]["value"].append(_user("u-deep", "deep@contoso.example"))
    payloads["identity"]["roleAssignableGroupOwners"] = {
        "value": [{"groupId": chain[-1], "owners": [{"@odata.type": "#microsoft.graph.user", "id": "u-deep"}]}]
    }
    snapshot = _snapshot(payloads)

    # deep owns g-5 -> ... -> g-0 -> g-ra -> GA is 8 hops.
    assert _path_from(analyze_attack_graph(snapshot), "deep@contoso.example") is None
    deep = _path_from(analyze_attack_graph(snapshot, max_depth=8), "deep@contoso.example")
    assert deep is not None and deep["hop_count"] == 8
    assert all(path["hop_count"] <= 5 for path in analyze_attack_graph(snapshot)["paths"])


def _many_app_owners() -> dict[str, Any]:
    payloads = _payloads()
    owners = payloads["app_consent"]["servicePrincipalOwners"]["value"]
    assignments = payloads["app_consent"]["servicePrincipalAppRoleAssignments"]["value"][0]["assignments"]
    for index in range(15):
        user_id = f"u-app-owner-{index}"
        sp_id = f"sp-extra-{index}"
        payloads["identity"]["users"]["value"].append(_user(user_id, f"appowner{index}@contoso.example"))
        payloads["identity"]["servicePrincipals"]["value"].append({"id": sp_id, "displayName": f"Extra {index}", "appId": f"app-{index}"})
        owners.append({"servicePrincipalId": sp_id, "owners": [{"@odata.type": "#microsoft.graph.user", "id": user_id}]})
        assignments.append({"id": f"assign-{index}", "appRoleId": ROLE_MANAGEMENT_RW, "principalId": sp_id, "principalType": "ServicePrincipal", "resourceId": "sp-graph"})
    return payloads


def test_count_bound_keeps_highest_risk_paths() -> None:
    payloads = _many_app_owners()
    analysis = analyze_attack_graph(_snapshot(payloads))

    assert len(analysis["paths"]) == 10
    assert analysis["summary"]["paths_found"] > 10
    assert analysis["summary"]["routes_found"] == 17 and analysis["summary"]["path_count"] == 10
    scores = [path["risk_score"] for path in analysis["paths"]]
    assert scores == sorted(scores, reverse=True)


# Fifteen owners and one more tie on the score, so their ids decide. The eligible user without MFA is ranked last, and is the
# only route of its rule.
_OWNERS = [f"user:u-app-owner-{index}" for index in sorted(map(str, range(15)))]


@pytest.mark.parametrize(("limit", "expected"), [
    (0, []),
    (1, _OWNERS[:1]),
    (2, [_OWNERS[0], "user:u-eligible"]),
    (3, [*_OWNERS[:2], "user:u-eligible"]),
    (10, [*_OWNERS[:9], "user:u-eligible"]),
    (17, [*_OWNERS, "user:u-owner", "user:u-eligible"]),
    (99, [*_OWNERS, "user:u-owner", "user:u-eligible"]),
])
@pytest.mark.parametrize("backwards", [False, True])
def test_the_count_limit_lists_the_best_routes_in_order_and_one_of_each_rule(limit: int, expected: list[str], backwards: bool) -> None:
    payloads = _many_app_owners()
    if backwards:  # the order in which the tenant lists its objects decides nothing
        for sections in payloads.values():
            for section in sections.values():
                section["value"].reverse()

    analysis = analyze_attack_graph(_snapshot(payloads), max_paths=limit)

    assert [path["source_id"] for path in analysis["paths"]] == expected
    assert [path["foothold"] for path in analysis["paths"]] == [
        "no_mfa" if source == "user:u-eligible" else "ordinary_user" for source in expected]
    assert analysis["summary"]["routes_found"] == 17


def test_footholds_that_share_a_route_stand_where_the_best_of_them_stands() -> None:
    payloads = _many_app_owners()
    owners = payloads["app_consent"]["servicePrincipalOwners"]["value"]
    for row in owners:
        if row["servicePrincipalId"] == "sp-extra-3":
            row["owners"] = [{"@odata.type": "#microsoft.graph.user", "id": user} for user in ("u-plain", "u-app-owner-3")]

    paths = analyze_attack_graph(_snapshot(payloads), max_paths=99)["paths"]

    ranking = [(-path["risk_score"], path["hop_count"], path["source_id"]) for path in paths]
    assert ranking == sorted(ranking)
    (shared,) = [path for path in paths if path["source_id"] == "user:u-app-owner-3"]
    assert (shared["foothold_count"], shared["also_reachable_from"]) == (2, ["plain@contoso.example"])
    assert "user:u-plain" not in {path["source_id"] for path in paths}


def test_an_empty_input_is_not_replaced_by_the_default_fixture() -> None:
    assert analyze_attack_graph(_snapshot({}))["paths"] == []


@pytest.mark.parametrize(("sections", "kind", "prefix"), [
    (("service_principals", "service_principal_credential_objects"), "service_principal", "sp"),
    (("applications", "application_credential_objects"), "application", "app"),
])
def test_identity_records_come_before_credential_records(sections: tuple[str, str], kind: str, prefix: str) -> None:
    first, second = sections
    # The credential rows repeat "one" with another key, and the last of them is the one that is kept.
    snapshot = {
        first: {"records": [{"id": "one", "key": "i1", "display_name": "First", "app_id": "a1"}, "text", None, {"display_name": "No id"},
                            {"id": "one", "key": "i2", "display_name": "Repeat", "app_id": "a9"}]},
        second: {"records": [
            {"id": "one", "key": "c0", "display_name": "Earlier", "app_id": "a7"}, {"id": "two", "key": "c2", "display_name": "Only here"},
            {"id": "one", "key": "c1", "display_name": "Later", "app_id": "a8"}, {"id": "one", "key": "c3", "display_name": "Last"}]},
    }

    nodes = build_attack_graph(snapshot).nodes

    assert list(nodes) == [f"{prefix}:one", f"{prefix}:two"] and {node["type"] for node in nodes.values()} == {kind}
    assert (nodes[f"{prefix}:one"]["label"], nodes[f"{prefix}:one"]["app_id"]) == ("First", "a1")
    assert [nodes[f"{prefix}:{name}"]["credential_record"][:2] for name in ("one", "two")] == [
        (second, snapshot[second]["records"][3]), (second, snapshot[second]["records"][1])]
    if kind == "application":
        assert [nodes[f"app:{name}"]["record"][1]["key"] for name in ("one", "two")] == ["i1", "c2"]
    for broken in ({}, {first: None, second: []}, {first: {"records": {}}, second: {"records": None}}):
        assert build_attack_graph(broken).nodes == {}


_NOW = datetime(2026, 10, 18, tzinfo=UTC)
_SHORT = {"start_date_time": "2026-10-01T00:00:00Z", "end_date_time": "2027-01-01T00:00:00Z"}
_LONG = {"start_date_time": "2026-01-01T00:00:00Z", "end_date_time": "2030-01-01T00:00:00Z"}
_EXPIRED = {"start_date_time": "2010-01-01T00:00:00Z", "end_date_time": "2025-01-01T00:00:00Z"}


@pytest.mark.parametrize(("passwords", "keys", "current", "state"), [
    ([_SHORT, _LONG], None, True, "long_lived"),  # the first current password does not decide alone
    ([_LONG, _SHORT], None, True, "long_lived"),
    ([_EXPIRED, _SHORT], None, True, None),
    ([{**_SHORT, "start_date_time": None}], None, True, None),
    ([{"start_date_time": "2024-10-18T00:00:00Z", "end_date_time": "2026-10-18T00:00:01Z"}], None, True, None),  # 730 days
    ([{"start_date_time": "2024-10-17T00:00:00Z", "end_date_time": "2026-10-18T00:00:01Z"}], None, True, "long_lived"),  # 731 days
    ([{**_LONG, "start_date_time": "2026-10-18T00:00:00Z"}], None, True, "long_lived"),  # valid from now on
    ([_EXPIRED], [_LONG], True, None),  # a key is a foothold too, but never a long-lived secret
    ([], [_EXPIRED, _SHORT], True, None),
    ([_EXPIRED, "text", None], [_EXPIRED], False, None),
    ("text", {"end_date_time": "2030-01-01T00:00:00Z"}, False, None),
])
def test_the_credential_state_reads_every_password_and_then_the_keys(passwords: Any, keys: Any, current: bool, state: str | None) -> None:
    graph = build_attack_graph({"application_credential_objects": {"records": [
        {"id": "app-obj", "key": "k", "password_credentials": passwords, "key_credentials": keys}]}}, now=_NOW)

    assert [edge.attrs for edge in graph.edges] == ([{"validity": state} if state else {}] if current else [])
    assert graph.nodes["app:app-obj"].get("secret_state") == state


def test_each_password_date_is_converted_once(monkeypatch: pytest.MonkeyPatch) -> None:
    read: list[Any] = []
    convert = attack_graph._parse_datetime
    monkeypatch.setattr(attack_graph, "_parse_datetime", lambda value: read.append(value) or convert(value))

    build_attack_graph({"application_credential_objects": {"records": [
        {"id": "app-obj", "key": "k", "password_credentials": [_EXPIRED, _SHORT]}]}}, now=_NOW)

    assert sorted(read) == sorted([*_EXPIRED.values(), *_SHORT.values()])


def test_every_hop_evidence_ref_points_at_a_normalized_record() -> None:
    snapshot = _snapshot()
    analysis = analyze_attack_graph(snapshot)

    assert analysis["paths"]
    for path in analysis["paths"]:
        for hop in path["hops"] + path["breakpoints"]:
            ref = hop["evidence_ref"]
            assert ref["artifact_kind"] == "normalized_json"
            assert ref["collector"]
            section = ref["artifact_path"].removeprefix("normalized/").removesuffix(".json")
            keys = {record.get("key") for record in snapshot[section]["records"]}
            assert ref["record_key"] in keys, (section, ref["record_key"])


def test_findings_and_report_pack_carry_graph_paths() -> None:
    snapshot = _snapshot()
    findings = build_findings([], normalized_snapshot=snapshot)
    by_rule = {item["rule_id"]: item for item in findings if str(item.get("rule_id")).startswith("attack_path.")}

    assert "attack_path.app_owner_to_tier0" in by_rule
    owner_finding = by_rule["attack_path.app_owner_to_tier0"]
    assert owner_finding["severity"] == "critical"
    assert "T1098.001" in owner_finding["framework_mappings"]["mitre_attack"]
    assert {ref["artifact_path"] for ref in owner_finding["evidence_refs"]} == {
        "normalized/app_owner_edges.json",
        "normalized/application_consents.json",
    }

    analysis = analyze_attack_graph(snapshot)
    pack = build_report_pack(
        tenant_name="contoso",
        overall_status="ok",
        findings=findings,
        evidence_paths=[],
        attack_graph=analysis,
    )
    assert pack["attack_paths"][0]["kind"] == "privilege_graph"
    assert pack["attack_graph"]["node_count"] == analysis["summary"]["node_count"]
    finding_ids = {item["id"] for item in findings}
    for path in pack["attack_paths"]:
        if path.get("finding_id"):
            assert path["finding_id"] in finding_ids


def test_keyword_path_is_kept_when_graph_has_no_path() -> None:
    findings = [
        {"id": "f-1", "rule_id": "identity.user_mfa_not_registered", "title": "MFA missing", "severity": "medium", "status": "open", "category": "identity"},
        {"id": "f-2", "rule_id": "app_consent.high_privilege", "title": "OAuth grant", "severity": "high", "status": "open", "category": "app_consent"},
    ]
    empty = analyze_attack_graph({})
    pack = build_report_pack(tenant_name="t", overall_status="ok", findings=findings, evidence_paths=[], attack_graph=empty)

    assert pack["attack_paths"][0]["id"] == "attack_path:primary"
    assert pack["attack_graph"]["path_count"] == 0


def test_long_lived_app_secret_is_a_foothold_without_sensitive_keys() -> None:
    import re

    payloads = _payloads()
    payloads["identity"]["applications"] = {"value": [{"id": "app-obj", "displayName": "Payroll Export", "signInAudience": "AzureADMyOrg"}]}
    payloads["app_credentials"] = {
        "applicationCredentials": {
            "value": [
                {
                    "id": "app-obj",
                    "display_name": "Payroll Export",
                    "app_id": "app-payroll",
                    "password_credentials": [
                        {"key_id": "k1", "start_date_time": "2024-01-01T00:00:00Z", "end_date_time": "2099-01-01T00:00:00Z"}
                    ],
                }
            ]
        }
    }
    analysis = analyze_attack_graph(_snapshot(payloads))
    path = _path_from(analysis, "Payroll Export")

    assert path is not None
    assert path["foothold"] == "long_lived_secret"
    assert [hop["edge"] for hop in path["hops"]] == ["credential", "authenticates_as", "has_app_role"]
    assert path["hops"][0]["technique"] == "T1552"
    assert path["hops"][0]["evidence_ref"]["artifact_path"] == "normalized/application_credential_objects.json"

    sensitive = re.compile(r"(secret|password|credential|token|authorization)", re.IGNORECASE)

    def keys(value: Any) -> list[str]:
        if isinstance(value, dict):
            return [str(key) for key in value] + [item for child in value.values() for item in keys(child)]
        if isinstance(value, list):
            return [item for child in value for item in keys(child)]
        return []

    assert not [key for key in keys(analysis) if sensitive.search(key)]


@pytest.mark.parametrize(
    ("start", "end"),
    [
        ("2010-01-01T00:00:00Z", "2025-01-01T00:00:00Z"),  # expired despite its long lifetime
        ("2027-01-01T00:00:00Z", "2035-01-01T00:00:00Z"),  # not active yet
        ("2010-01-01T00:00:00Z", "2026-10-18T00:00:00Z"),  # expiry boundary
        ("2010-01-01T00:00:00Z", None),  # unknown validity is not proof of usability
        ("2010-01-01T00:00:00Z", "invalid-date"),
    ],
)
def test_unusable_app_secret_does_not_create_a_credential_foothold(start: str, end: str | None) -> None:
    payloads = _payloads()
    payloads["app_credentials"] = {
        "applicationCredentials": {
            "value": [{
                "id": "app-obj",
                "display_name": "Payroll Export",
                "app_id": "app-payroll",
                "password_credentials": [{"start_date_time": start, "end_date_time": end}],
            }]
        }
    }
    snapshot = _snapshot(payloads)
    now = datetime(2026, 10, 18, tzinfo=UTC)
    graph = build_attack_graph(snapshot, now=now)

    assert not any(edge.edge == "credential" and edge.target == "app:app-obj" for edge in graph.edges)
    assert _path_from(analyze_attack_graph(snapshot, now=now), "Payroll Export") is None
    # Independent observed ownership remains useful even without that foothold.
    assert _path_from(analyze_attack_graph(snapshot, now=now), "owner@contoso.example") is not None


def test_expired_secret_does_not_hide_an_independently_current_long_lived_secret() -> None:
    snapshot = _snapshot()
    snapshot["application_credential_objects"] = {"records": [{
        "id": "app-obj", "key": "app:app-obj", "display_name": "Payroll Export", "app_id": "app-payroll",
        "password_credentials": [
            {"start_date_time": "2010-01-01T00:00:00Z", "end_date_time": "2025-01-01T00:00:00Z"},
            {"start_date_time": "2026-01-01T00:00:00Z", "end_date_time": "2030-01-01T00:00:00Z"},
        ],
    }]}
    path = _path_from(analyze_attack_graph(snapshot, now=datetime(2026, 10, 18, tzinfo=UTC)), "Payroll Export")

    assert path is not None and path["foothold"] == "long_lived_secret"
    assert path["execution_verified"] is False
    assert any("possession and successful use" in item for item in path["unmet_preconditions"])


def test_offline_known_bad_bundle_stays_contract_valid(tmp_path: Path) -> None:
    assert run_offline(KNOWN_BAD, tmp_path, "contoso", "kb") == 0
    run_dir = tmp_path / "contoso-kb"
    validation = json.loads((run_dir / "validation.json").read_text(encoding="utf-8"))
    report_pack = json.loads((run_dir / "reports" / "report-pack.json").read_text(encoding="utf-8"))

    assert validation["valid"] is True, validation["issues"]
    assert "attack_paths" in report_pack


def test_offline_demo_tenant_reports_graph_paths_with_valid_contract(tmp_path: Path) -> None:
    sample = json.loads(DEMO_TENANT.read_text(encoding="utf-8"))
    sample_path = tmp_path / "demo.json"
    sample_path.write_text(json.dumps(copy.deepcopy(sample)), encoding="utf-8")

    assert run_offline(sample_path, tmp_path, "halcyon", "graph") == 0
    run_dir = tmp_path / "halcyon-graph"
    validation = json.loads((run_dir / "validation.json").read_text(encoding="utf-8"))
    report_pack = json.loads((run_dir / "reports" / "report-pack.json").read_text(encoding="utf-8"))
    findings = json.loads((run_dir / "findings" / "findings.json").read_text(encoding="utf-8"))

    assert validation["valid"] is True, validation["issues"]
    first = report_pack["attack_paths"][0]
    assert first["kind"] == "privilege_graph"
    assert first["source"] == "tom.fielding@halcyonfreight.example"
    assert first["target"].endswith("RoleManagement.ReadWrite.Directory")
    assert report_pack["attack_graph"]["edge_count"] > 0
    rules = {item.get("rule_id") for item in findings}
    assert "attack_path.app_owner_to_tier0" in rules
    for path in report_pack["attack_paths"]:
        for hop in path["hops"]:
            assert (run_dir / hop["evidence_ref"]["artifact_path"]).is_file()


class _IdentityClient:
    def __init__(self) -> None:
        self.paths: list[tuple[str, dict[str, Any]]] = []

    def get_json(self, path, params=None, full_url=False):  # noqa: ANN001, ARG002
        return {"value": []}

    def get_all(self, path, params=None):  # noqa: ANN001
        self.paths.append((path, dict(params or {})))
        responses = {
            "/groups": [{"id": "g-ra", "displayName": "Tier0", "isAssignableToRole": True}, {"id": "g-plain"}],
            "/roleManagement/directory/roleAssignments": [{"id": "ra-1", "principalId": "g-ra", "roleDefinitionId": GA}],
            "/groups/g-ra/members": [{"@odata.type": "#microsoft.graph.group", "id": "g-nested"}],
            "/groups/g-nested/members": [{"@odata.type": "#microsoft.graph.user", "id": "u-1"}],
            "/groups/g-ra/owners": [{"@odata.type": "#microsoft.graph.user", "id": "u-owner"}],
        }
        return responses.get(path, [])


def test_identity_collector_reads_privileged_group_members_and_owners_only() -> None:
    from azure_tenant_audit.collectors.identity import IdentityCollector

    client = _IdentityClient()
    result = IdentityCollector().run({"client": client, "top": 500, "audit_logger": None})

    fanout = [path for path, _params in client.paths if path.startswith("/groups/")]
    assert fanout == ["/groups/g-ra/members", "/groups/g-ra/owners", "/groups/g-nested/members", "/groups/g-nested/owners"]
    assert all(params == {"$select": "id,displayName,userPrincipalName"} for path, params in client.paths if path.startswith("/groups/"))
    groups_params = next(params for path, params in client.paths if path == "/groups")
    assert "isAssignableToRole" in groups_params["$select"]
    members = result.payload["roleAssignableGroupMembers"]["value"]
    assert [row["groupId"] for row in members] == ["g-ra", "g-nested"]
    assert result.payload["roleAssignableGroupOwners"]["value"][0]["owners"][0]["id"] == "u-owner"
    assert {row["name"] for row in result.coverage} >= {"roleAssignableGroupMembers", "roleAssignableGroupOwners"}


def test_app_credentials_collector_keeps_owner_ids_for_the_graph() -> None:
    from azure_tenant_audit.collectors.app_credentials import AppCredentialsCollector

    class _Client:
        def get_all(self, path, params=None):  # noqa: ANN001, ARG002
            if path == "/applications":
                return [{"id": "app-1", "displayName": "Bot", "appId": "a1"}]
            if path.startswith("/applications/app-1/owners"):
                return [{"@odata.type": "#microsoft.graph.user", "id": "owner-1"}]
            return []

    result = AppCredentialsCollector().run({"client": _Client(), "top": 100})
    app = result.payload["applicationCredentials"]["value"][0]
    assert app["owner_count"] == 1
    assert app["owners"] == [{"id": "owner-1", "@odata.type": "#microsoft.graph.user"}]

    snapshot = build_normalized_snapshot(
        tenant_name="t", run_id="r", collector_payloads={"app_credentials": result.payload}
    )
    edge = snapshot["app_owner_edges"]["records"][0]
    assert edge["target_type"] == "application" and edge["owner_id"] == "owner-1"


def test_app_consent_reads_role_grants_from_microsoft_graph_wherever_it_is_listed() -> None:
    from azure_tenant_audit.collectors.app_consent import AppConsentCollector

    principals = [{"id": f"sp-{index}", "displayName": f"App {index}", "appId": f"app-{index}"} for index in range(12)]
    principals.append({"id": "sp-graph", "displayName": "Microsoft Graph", "appId": GRAPH_APP_ID})

    class _Client:
        def __init__(self) -> None:
            self.paths: list[str] = []

        def get_all(self, path, params=None):  # noqa: ANN001, ARG002
            self.paths.append(path)
            if path == "/servicePrincipals":
                return principals
            return []

        def get_json(self, path, params=None, full_url=False):  # noqa: ANN001, ARG002
            return {"value": self.get_all(path, params)}

    client = _Client()
    AppConsentCollector().run({"client": client, "top": 100, "audit_logger": None})
    assert "/servicePrincipals/sp-graph/appRoleAssignedTo" in client.paths
    assert "/servicePrincipals/sp-11/appRoleAssignedTo" not in client.paths
    assert "/servicePrincipals/sp-11/owners" in client.paths


HELPDESK = "729827e3-9c14-49f7-bb1b-9608f156bbb8"


def _admin_routes_payloads() -> dict[str, Any]:
    payloads = _payloads()
    identity = payloads["identity"]
    identity["users"]["value"].extend([
        _user("u-alice", "alice@contoso.example"),
        _user("u-bob", "bob@contoso.example"),
        _user("u-grpowner", "grpowner@contoso.example"),
    ])
    identity["roleAssignableGroupMembers"]["value"].append(
        {"groupId": "g-ra", "members": [{"@odata.type": "#microsoft.graph.user", "id": "u-alice"}]}
    )
    identity["roleAssignableGroupOwners"] = {
        "value": [{"groupId": "g-ra", "owners": [{"@odata.type": "#microsoft.graph.user", "id": "u-grpowner"}]}]
    }
    payloads["identity_governance"]["roleEligibilitySchedules"]["value"].append(
        {"id": "elig-ga", "principalId": "u-bob", "roleDefinitionId": GA, "memberType": "Direct"}
    )
    return payloads


def test_group_member_and_eligible_admins_are_not_ordinary_user_footholds() -> None:
    """R007: an intended administrator (through a role-assignable group or PIM) is not an escalation route."""
    snapshot = _snapshot(_admin_routes_payloads())
    analysis = analyze_attack_graph(snapshot)

    assert _path_from(analysis, "alice@contoso.example") is None
    assert _path_from(analysis, "bob@contoso.example") is None
    assert _path_from(analysis, "nested@contoso.example") is None
    # A genuine non-admin foothold that controls the privileged group is still a route.
    owner_path = _path_from(analysis, "grpowner@contoso.example")
    assert owner_path is not None
    assert [hop["edge"] for hop in owner_path["hops"]] == ["owns_group", "has_role"]
    # An administrator with an independent entry edge (no MFA registration) stays a route.
    assert _path_from(analysis, "eligible@contoso.example") is not None

    findings = build_findings([], normalized_snapshot=snapshot)
    texts = [str(item.get("description") or "") + str(item.get("title") or "") for item in findings
             if str(item.get("rule_id")).startswith("attack_path.")]
    assert not [text for text in texts if "alice@contoso.example" in text or "bob@contoso.example" in text]


def test_reset_roles_do_not_reach_members_of_role_assignable_groups() -> None:
    """R008: Entra blocks Helpdesk-style resets of role-assignable group members."""
    payloads = _admin_routes_payloads()
    identity = payloads["identity"]
    identity["users"]["value"].append(_user("u-helpdesk", "helpdesk@contoso.example"))
    identity["roleDefinitions"]["value"].append({"id": HELPDESK, "displayName": "Helpdesk Administrator"})
    identity["roleAssignments"]["value"].append({"id": "ra-hd", "principalId": "u-helpdesk", "roleDefinitionId": HELPDESK})
    graph = build_attack_graph(_snapshot(payloads))

    reset_targets = {edge.target for edge in graph.edges if edge.edge == "can_reset"}
    assert "user:u-plain" in reset_targets
    assert "user:u-alice" not in reset_targets
    assert "user:u-nested" not in reset_targets
    # Entra protects the owners of a role-assignable group from these resets too.
    assert "user:u-grpowner" not in reset_targets
    analysis = analyze_attack_graph(_snapshot(payloads))
    reset_hops = [hop for path in analysis["paths"] for hop in path["hops"] if hop["edge"] == "can_reset"]
    assert not [hop for hop in reset_hops if hop["to_id"] in {"user:u-alice", "user:u-nested", "user:u-grpowner"}]


# ---- every route counts for its rule -------------------------------------------------------------------------------

NO_MFA_RULE = "attack_path.no_mfa_to_tier0"
APP_OWNER_RULE = "attack_path.app_owner_to_tier0"
SECURITY_ADMIN = "194ae4cb-b126-40b2-bd5b-6091b380977d"


def _rule_rows(snapshot: dict[str, Any], rule_id: str) -> set[tuple[str, str | None]]:
    ledger = [{"collector": name, "coverage_status": "complete"}
              for name in ("identity", "app_consent", "directory_relationships", "identity_governance", "auth_methods")]
    alignment = build_baseline_alignment(
        build_findings([], normalized_snapshot=snapshot), normalized_snapshot=snapshot, coverage_ledger=ledger
    )
    return {
        (rule["status"], rule.get("reason"))
        for framework in alignment["frameworks"].values()
        for control in framework.get("controls") or []
        for rule in control["rule_statuses"]
        if rule["rule_id"] == rule_id
    }


def _routes_without_finding(snapshot: dict[str, Any]) -> dict[str, int]:
    return {row["rule_id"]: row["count"] for row in analyze_attack_graph(snapshot)["summary"]["routes_without_finding"]}


def test_many_app_owner_routes_do_not_push_out_the_route_of_a_user_without_mfa() -> None:
    snapshot = _snapshot(_many_app_owners())
    analysis = analyze_attack_graph(snapshot)

    assert _path_from(analysis, "eligible@contoso.example") is not None
    assert {status for status, _reason in _rule_rows(snapshot, NO_MFA_RULE)} == {"fail"}
    # The app owners that did not fit in the list are counted, so the rule never reads clean once the listed ones are gone.
    assert _routes_without_finding(snapshot) == {APP_OWNER_RULE: 7}
    assert rule_inputs_gap(APP_OWNER_RULE, snapshot) == "attack_routes_without_finding:7"


def test_a_route_below_the_finding_threshold_is_not_a_pass() -> None:
    payloads = _payloads()
    payloads["identity"]["roleDefinitions"]["value"].append({"id": SECURITY_ADMIN, "displayName": "Security Administrator"})
    payloads["identity"]["groups"]["value"].append({"id": "g-sec", "displayName": "Security team", "isAssignableToRole": True})
    payloads["identity"]["roleAssignableGroupMembers"]["value"].append(
        {"groupId": "g-sec", "members": [{"@odata.type": "#microsoft.graph.user", "id": "u-eligible"}]}
    )
    payloads["identity_governance"]["roleEligibilitySchedules"]["value"] = [
        {"id": "elig-sec", "principalId": "g-sec", "roleDefinitionId": SECURITY_ADMIN, "memberType": "Direct"}
    ]
    payloads["identity_governance"]["roleAssignmentSchedules"] = {"value": []}
    payloads["auth_methods"]["userRegistrationDetails"]["value"] = [
        {"id": user["id"], "userPrincipalName": user["userPrincipalName"], "isMfaRegistered": user["id"] != "u-eligible"}
        for user in payloads["identity"]["users"]["value"]
    ]
    snapshot = _snapshot(payloads)

    path = _path_from(analyze_attack_graph(snapshot), "eligible@contoso.example")
    assert path is not None and path["severity"] == "medium" and "finding_id" not in path
    assert _routes_without_finding(snapshot) == {NO_MFA_RULE: 1}
    assert _rule_rows(snapshot, NO_MFA_RULE) == {("not_assessed", "attack_routes_without_finding:1")}


def test_a_user_without_mfa_is_not_hidden_behind_an_ordinary_user_or_an_app_owner() -> None:
    payloads = _payloads()
    payloads["identity"]["roleAssignableGroupOwners"] = {
        "value": [{"groupId": "g-ra", "owners": [
            {"@odata.type": "#microsoft.graph.user", "id": "u-plain"},
            {"@odata.type": "#microsoft.graph.user", "id": "u-eligible"},
        ]}]
    }
    payloads["identity_governance"]["roleEligibilitySchedules"]["value"] = []
    snapshot = _snapshot(payloads)
    footholds = {path["source"]: path["foothold"] for path in analyze_attack_graph(snapshot)["paths"]}
    assert footholds["eligible@contoso.example"] == "no_mfa" and footholds["plain@contoso.example"] == "ordinary_user"

    payloads = _payloads()
    payloads["identity_governance"]["roleEligibilitySchedules"]["value"] = []
    payloads["auth_methods"]["userRegistrationDetails"]["value"][0]["isMfaRegistered"] = False
    snapshot = _snapshot(payloads)
    assert _routes_without_finding(snapshot) == {NO_MFA_RULE: 1}, "the owner's route is reported under the app owner rule"


# ---- delegated grants ----------------------------------------------------------------------------------------------


def _grants(*grants: tuple[str, str | None]) -> dict[str, Any]:
    payloads = _payloads()
    payloads["identity"]["applications"] = {"value": [{"id": "app-home", "displayName": "Home", "appId": "app-home-id"}]}
    payloads["app_consent"]["servicePrincipals"]["value"] += [
        {"id": "sp-home", "displayName": "Home", "appId": "app-home-id", "appOwnerOrganizationId": "tenant-home"},
        {"id": "sp-vendor", "displayName": "Vendor App", "appId": "app-vendor", "appOwnerOrganizationId": "tenant-vendor"},
    ]
    payloads["app_credentials"] = {
        "servicePrincipalCredentials": {"value": [{"id": "sp-vendor", "display_name": "Vendor App", "app_id": "app-vendor"}]}
    }
    payloads["app_consent"]["oauth2PermissionGrants"] = {
        "value": [
            {"id": f"grant-{index}", "clientId": "sp-vendor", "resourceId": "sp-graph",
             "scope": "User.Read Mail.Send RoleManagement.ReadWrite.Directory", "consentType": kind, "principalId": user}
            for index, (kind, user) in enumerate(grants)
        ]
    }
    return _snapshot(payloads)


def test_one_users_own_consent_is_not_a_route_to_tenant_control() -> None:
    snapshot = _grants(("Principal", "u-plain"))
    assert _path_from(analyze_attack_graph(snapshot), "Vendor App") is None
    graph = build_attack_graph(snapshot)
    targets = [graph.nodes[edge.target] for edge in graph.edges if edge.edge == "consented"]
    assert len(targets) == 2 and not any(node["tier0"] for node in targets)
    assert all("for plain@contoso.example only" in node["label"] for node in targets), "the edge stays and names the user"


@pytest.mark.parametrize(
    ("grants", "target"),
    [
        ([("AllPrincipals", None)], "Microsoft Graph Mail.Send (delegated)"),
        ([("Principal", "u-plain"), ("AllPrincipals", None)], "Microsoft Graph Mail.Send (delegated)"),
        ([("Principal", "u-admin")], "Microsoft Graph Mail.Send (delegated, for admin@contoso.example only)"),
        ([("Principal", "u-nested")], "Microsoft Graph Mail.Send (delegated, for nested@contoso.example only)"),
    ],
)
def test_consent_for_everyone_or_by_an_administrator_stays_a_route(grants: list[tuple[str, str | None]], target: str) -> None:
    path = _path_from(analyze_attack_graph(_grants(*grants)), "Vendor App")
    assert path is not None and path["target"] == target
    assert path["hops"][-1]["consent_type"] == grants[-1][0]
