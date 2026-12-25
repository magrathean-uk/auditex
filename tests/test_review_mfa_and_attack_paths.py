"""Conditional Access coverage, administrator roles, attack routes and the explorer page.

Each test holds a case in which missing or narrowed evidence used to read as covered, clear or complete, or in which an
emergency-access account or a limited role used to read as a gap. Synthetic data only: no tenant, browser or network.
"""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from auditex.demo import DEMO_AS_OF
from auditex.explorer import (
    _GRAPH_COLLECTORS,
    _attack_paths,
    _collector_rows,
    _paths_note,
    _route_evaluation,
    build_explorer_bundle,
    build_explorer_data,
)
from auditex.google_workspace.collectors import REGISTRY
from azure_tenant_audit.attack_graph import analyze_attack_graph, build_attack_graph
from azure_tenant_audit.autopilot import build_attack_paths, build_control_simulator
from azure_tenant_audit.baselines import rule_evidence_collectors
from azure_tenant_audit.cli import run_offline
from azure_tenant_audit.effective_admins import admin_scope
from azure_tenant_audit.findings import build_findings
from azure_tenant_audit.identity_controls import (
    AdminScope,
    Evidence,
    compact_targeting,
    evaluate_administrator_mfa,
    evaluate_effective_mfa,
    evaluate_legacy_authentication_block,
    policy_targeting,
)
from azure_tenant_audit.normalize import build_normalized_snapshot

REPO_ROOT = Path(__file__).resolve().parents[1]
DEMO = REPO_ROOT / "examples" / "demo_tenant" / "demo_tenant.json"
HARNESS = Path(__file__).with_name("explorer_dom_harness.js")
SCRIPT = REPO_ROOT / "src" / "auditex" / "explorer_assets" / "explorer.js"
NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="Node is not installed")

GLOBAL_ADMIN = "62e90394-69f5-4237-9190-012177145e10"
EXCHANGE_ADMIN = "29232cdf-9323-42fd-ade2-1d097af3e4de"
USER_ADMIN = "fe930be7-5e62-47db-91af-98c3a49a38b1"
APPLICATION_ADMIN = "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3"
HELPDESK = "729827e3-9c14-49f7-bb1b-9608f156bbb8"
ROLE_MANAGEMENT_RW = "9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8"
PHISHING_RESISTANT = "00000000-0000-0000-0000-000000000004"
ADMIN, OPS, EMERGENCY, EMERGENCY_GROUP = "u-admin", "u-ops", "u-emergency", "g-emergency"
ALL_USERS = {"includeUsers": ["All"]}
EXCLUDE_FILTER = {"mode": "exclude", "rule": 'CustomSecurityAttribute.App_Exempt -eq "yes"'}


def _policy(
    policy_id: str = "ca-1",
    *,
    users: dict[str, Any] | None = None,
    grant: dict[str, Any] | None = None,
    applications: dict[str, Any] | None = None,
    client_app_types: list[str] | None = None,
    **conditions: Any,
) -> dict[str, Any]:
    return {
        "id": policy_id,
        "displayName": f"Policy {policy_id}",
        "state": "enabled",
        "conditions": {
            "users": users or ALL_USERS,
            "applications": {"includeApplications": ["All"], **(applications or {})},
            "clientAppTypes": client_app_types or ["all"],
            **conditions,
        },
        "grantControls": grant or {"operator": "OR", "builtInControls": ["mfa"]},
    }


def _roles(*roles: str, **exclusions: Any) -> dict[str, Any]:
    return {"includeRoles": list(roles), **exclusions}


def _collected(*rows: dict[str, Any]) -> Evidence:
    return Evidence("collected", tuple(rows))


def _scope(
    held: dict[str, tuple[str, ...]],
    *,
    eligible: dict[str, tuple[str, ...]] | None = None,
    groups: dict[str, tuple[str, ...]] | None = None,
) -> AdminScope:
    """The scope the pipeline builds from the administrator set's own records."""
    rows = []
    for principal in {**held, **(eligible or {})}:
        roles = [{"role_definition_id": role, "route": "direct_active", "scope": "/"} for role in held.get(principal, ())]
        roles += [{"role_definition_id": role, "route": "pim_eligible"} for role in (eligible or {}).get(principal, ())]
        rows.append({"kind": "effective_admin", "counted": True, "principal_id": principal, "is_guest": False, "roles": roles})
    return _scope_of(rows, groups)


def _scope_of(rows: list[dict[str, Any]], groups: dict[str, tuple[str, ...]] | None = None) -> AdminScope:
    summary = {"kind": "effective_admin_set_summary", "state": "complete", "guest_admin_count": 0}
    definitions = [
        {"id": GLOBAL_ADMIN, "display_name": "Global Administrator"},
        {"id": EXCHANGE_ADMIN, "display_name": "Exchange Administrator"},
    ]
    edges = [
        {"relationship": "member", "group_id": group, "member_id": member}
        for group, members in (groups or {}).items()
        for member in members
    ]
    scope = admin_scope([summary, *rows], definitions, edges)
    assert scope is not None
    return scope


def _verdict_inputs(policies: tuple[dict[str, Any], ...]) -> dict[str, Any]:
    return {
        "policies": _collected(*policies),
        "security_defaults": _collected({"id": "sd", "isEnabled": False}),
        "lookups": {},
    }


def _mfa(*policies: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
    return evaluate_effective_mfa(**_verdict_inputs(policies), authentication_strengths=_collected(), **kwargs)


def _admin(*policies: dict[str, Any], scope: AdminScope, **kwargs: Any) -> dict[str, Any]:
    return evaluate_administrator_mfa(
        **_verdict_inputs(policies), authentication_strengths=_collected(), admin_scope=scope, **kwargs
    )


def _legacy(**kwargs: Any) -> dict[str, Any]:
    policy = _policy(
        client_app_types=["exchangeActiveSync", "other"], grant={"operator": "OR", "builtInControls": ["block"]}, **kwargs
    )
    return evaluate_legacy_authentication_block(**_verdict_inputs((policy,)))


# --- Conditional Access: conditions that narrow a policy ---------------------------------------------------------


@pytest.mark.parametrize(
    ("mode", "reason"), [("exclude", "excludes_applications"), ("include", "not_all_cloud_apps")]
)
def test_an_application_filter_keeps_a_policy_from_covering_all_apps(mode: str, reason: str) -> None:
    applications = {"applicationFilter": {**EXCLUDE_FILTER, "mode": mode}}
    mfa = _mfa(_policy(applications=applications))
    admin = _admin(_policy(applications=applications), scope=_scope({ADMIN: (GLOBAL_ADMIN,)}))
    legacy = _legacy(applications=applications)

    assert (mfa["verdict"], admin["verdict"], legacy["verdict"]) == ("not_enforced", "not_enforced", "not_blocked")
    assert mfa["non_qualifying_mfa_policies"][0]["reasons"] == [reason]
    assert admin["non_qualifying_mfa_policies"][0]["reasons"] == [reason]
    assert legacy["non_qualifying_block_policies"][0]["reasons"] == [reason]


@pytest.mark.parametrize(
    ("condition", "name"),
    [
        ({"agentIdRiskLevels": ["high"]}, "agentIdRiskLevels"),
        ({"deviceStates": {"excludeStates": ["compliant"]}}, "deviceStates"),
        ({"clientApplications": {"includeServicePrincipals": ["sp-1"]}}, "clientApplications"),
        ({"devices": {"excludeDevices": ["Compliant"]}}, "devices.excludeDevices"),
    ],
)
def test_a_condition_the_reader_does_not_know_makes_every_verdict_unknown(condition: dict[str, Any], name: str) -> None:
    verdicts = [
        _mfa(_policy(**condition)),
        _admin(_policy(**condition), scope=_scope({ADMIN: (GLOBAL_ADMIN,)})),
        _legacy(**condition),
    ]

    for verdict in verdicts:
        assert verdict["verdict"] == "unknown", verdict["control"]
        assert name in verdict["basis_summary"]


def test_empty_unknown_conditions_change_nothing_and_the_published_targeting_keeps_its_fields() -> None:
    empty = {"agentIdRiskLevels": None, "clientApplications": {"includeServicePrincipals": []}, "deviceStates": {}}

    assert _mfa(_policy(**empty))["verdict"] == "enforced"
    published = compact_targeting(policy_targeting(_policy(applications={"applicationFilter": EXCLUDE_FILTER}, agentIdRiskLevels=["high"])))
    assert not {"application_filter_mode", "unread_conditions"} & set(published)


def test_an_mfa_policy_that_exempts_a_location_is_not_enforcement_and_the_location_is_named() -> None:
    policy = _policy(locations={"includeLocations": ["All"], "excludeLocations": ["AllTrusted"]})

    for verdict in (_mfa(policy), _admin(policy, scope=_scope({ADMIN: (GLOBAL_ADMIN,)}))):
        assert verdict["verdict"] == "not_enforced"
        assert verdict["non_qualifying_mfa_policies"][0]["reasons"] == ["excludes_locations"]
        assert "AllTrusted" in verdict["basis_summary"]


@pytest.mark.parametrize("extra", [{"termsOfUse": ["tou-1"]}, {"customAuthenticationFactors": ["factor-1"]}])
def test_terms_of_use_or_a_custom_control_beside_mfa_is_an_alternative_only_under_or(extra: dict[str, Any]) -> None:
    either = _mfa(_policy(grant={"operator": "OR", "builtInControls": ["mfa"], **extra}))
    both = _mfa(_policy(grant={"operator": "AND", "builtInControls": ["mfa"], **extra}))

    assert either["verdict"] == "not_enforced"
    assert either["non_qualifying_mfa_policies"][0]["reasons"] == ["grant_operator_or_with_other_controls"]
    assert both["verdict"] == "enforced"

    strength = {"builtInControls": [], "authenticationStrength": {"id": PHISHING_RESISTANT}, **extra}
    scope = _scope({ADMIN: (GLOBAL_ADMIN,)})
    assert _admin(_policy(grant={"operator": "OR", **strength}), scope=scope)["phishing_resistant_verdict"] == "not_enforced"
    assert _admin(_policy(grant={"operator": "AND", **strength}), scope=scope)["phishing_resistant_verdict"] == "enforced"


# --- Conditional Access: who a role-targeted policy reaches -------------------------------------------------------


@pytest.mark.parametrize(
    "eligible",
    [
        {"role_definition_id": GLOBAL_ADMIN, "route": "pim_eligible"},
        {"role_definition_id": GLOBAL_ADMIN, "route": "via_group", "group_id": "g-1", "group_assignment": "eligible"},
    ],
)
def test_a_role_policy_does_not_reach_an_administrator_who_is_only_eligible_for_the_role(eligible: dict[str, Any]) -> None:
    active = {"role_definition_id": EXCHANGE_ADMIN, "route": "direct_active", "scope": "/"}
    row = {"kind": "effective_admin", "counted": True, "principal_id": ADMIN, "is_guest": False}
    for_global_admins = _policy("ca-ga", users=_roles(GLOBAL_ADMIN))

    # An active Exchange Administrator is not covered by a policy for a role they have not activated.
    assert _admin(for_global_admins, scope=_scope_of([{**row, "roles": [active, eligible]}]))["verdict"] == "not_enforced"

    # Nor does that policy cover a user whom the all-users policy excludes by id.
    everyone_else = _policy("ca-all", users={**ALL_USERS, "excludeUsers": [ADMIN]})
    scope = _scope_of([{**row, "roles": [eligible]}])
    assert _mfa(everyone_else, for_global_admins, admin_scope=scope)["verdict"] == "enforced_with_exclusions"
    assert _admin(everyone_else, for_global_admins, scope=scope)["verdict"] == "not_enforced"

    # The same holds for one policy that names every role anyone holds.
    alone = _admin(for_global_admins, scope=scope)
    assert alone["verdict"] == "not_enforced" and "only eligible" in alone["basis_summary"]


def test_a_policy_for_the_excluded_role_covers_its_eligible_holders_because_both_apply_on_activation() -> None:
    everyone_else = _policy("ca-all", users={**ALL_USERS, "excludeRoles": [GLOBAL_ADMIN]})
    for_global_admins = _policy("ca-ga", users=_roles(GLOBAL_ADMIN))
    scope = _scope({}, eligible={ADMIN: (GLOBAL_ADMIN,)})

    assert _admin(everyone_else, for_global_admins, scope=scope)["verdict"] == "enforced"


@pytest.mark.parametrize(
    ("exclusion", "listed"),
    [({"excludeUsers": [EMERGENCY]}, EMERGENCY), ({"excludeGroups": [EMERGENCY_GROUP]}, EMERGENCY_GROUP)],
)
def test_a_listed_emergency_account_does_not_break_role_policies_that_share_the_work(
    exclusion: dict[str, Any], listed: str
) -> None:
    policies = (
        _policy("ca-ga", users=_roles(GLOBAL_ADMIN, **exclusion)),
        _policy("ca-exo", users=_roles(EXCHANGE_ADMIN, **exclusion)),
    )
    held = {ADMIN: (GLOBAL_ADMIN,), OPS: (EXCHANGE_ADMIN,), EMERGENCY: (GLOBAL_ADMIN,)}
    scope = _scope(held, groups={EMERGENCY_GROUP: (EMERGENCY,)})

    assert _admin(*policies, scope=scope, sanctioned=frozenset({listed}))["verdict"] == "enforced"
    assert _admin(*policies, scope=scope)["verdict"] == "not_enforced", "an account nobody listed is a gap"

    # The same holds when an all-users policy excludes the role and a role policy covers it.
    everyone_else = _policy("ca-all", users={**ALL_USERS, "excludeRoles": [GLOBAL_ADMIN]})
    assert _admin(everyone_else, policies[0], scope=scope, sanctioned=frozenset({listed}))["verdict"] == "enforced"


def test_a_role_only_the_emergency_account_holds_still_needs_a_policy() -> None:
    scope = _scope({OPS: (EXCHANGE_ADMIN,), EMERGENCY: (GLOBAL_ADMIN,)})
    exchange_only = _policy("ca-exo", users=_roles(EXCHANGE_ADMIN, excludeUsers=[EMERGENCY]))

    assert _admin(exchange_only, scope=scope, sanctioned=frozenset({EMERGENCY}))["verdict"] == "not_enforced"


# --- emergency-access exclusions when the role read failed --------------------------------------------------------


@pytest.mark.parametrize("refused", [True, False])
def test_a_role_policy_is_judged_for_the_emergency_accounts_when_the_role_assignments_were_refused(refused: bool) -> None:
    assignments = {"error": "Forbidden", "error_class": "insufficient_permissions"} if refused else {"value": []}
    snapshot = build_normalized_snapshot(
        tenant_name="example",
        run_id="r",
        collector_payloads={
            "identity": {
                "users": {"value": [{"id": EMERGENCY, "displayName": "Emergency", "userPrincipalName": "emergency@example.com"}]},
                "groups": {"value": []},
                "roleDefinitions": {"value": [{"id": GLOBAL_ADMIN, "displayName": "Global Administrator"}]},
                "roleAssignments": assignments,
            },
            "conditional_access": {"conditionalAccessPolicies": {"value": [_policy(users=_roles(GLOBAL_ADMIN))]}},
        },
        break_glass_accounts=["emergency@example.com"],
    )
    found = [row for row in build_findings([], normalized_snapshot=snapshot) if row["rule_id"] == "ca.break_glass_exclusion_missing"]

    assert [row["evidence"]["policies"][0]["reach"] for row in found] == (["administrator_roles_unverified"] if refused else [])


# --- attack paths and the privilege graph -------------------------------------------------------------------------


def test_failed_reads_are_neither_an_attack_path_nor_a_risk_reduction() -> None:
    failed = [
        {
            "id": f"{collector}:permission",
            "rule_id": "collector.issue.permission",
            "severity": "high",
            "status": "open",
            "title": f"{collector} collector issue",
            "description": "Auditex could not read the requested Microsoft 365 surface with the supplied identity.",
        }
        for collector in ("auth_methods", "app_consent")
    ]
    unverified = {"id": "mfa", "rule_id": "ca.enforcement_unverified", "severity": "medium", "status": "open", "title": "MFA not verified"}

    assert build_attack_paths([*failed, unverified]) == []
    simulator = build_control_simulator([*failed, unverified])
    assert simulator["actions"] == [] and simulator["current_risk_score"] == 0


def _section(*rows: dict[str, Any]) -> dict[str, Any]:
    return {"records": list(rows)}


def _user(user_id: str) -> dict[str, Any]:
    return {"id": user_id, "key": f"user:{user_id}", "principal_name": f"{user_id}@example.com", "user_type": "Member", "enabled": True}


def _role_definitions() -> dict[str, Any]:
    names = {USER_ADMIN: "User Administrator", APPLICATION_ADMIN: "Application Administrator", HELPDESK: "Helpdesk Administrator"}
    return _section(*({"id": key, "display_name": name} for key, name in names.items()))


@pytest.mark.parametrize("scope", ["/administrativeUnits/au-1", "/app-1"])
@pytest.mark.parametrize("role", [HELPDESK, APPLICATION_ADMIN])
def test_a_role_limited_to_a_unit_or_an_app_is_not_tenant_wide_control(scope: str, role: str) -> None:
    def graph(directory_scope: str | None) -> Any:
        assignment = {"id": "ra-1", "principal_id": "u-1", "role_definition_id": role, "directory_scope_id": directory_scope}
        return build_attack_graph(
            {"users": _section(_user("u-1"), _user("u-2")), "role_definitions": _role_definitions(), "role_assignments": _section(assignment)}
        )

    limited = graph(scope)
    (edge,) = limited.edges
    assert edge.edge == "has_role" and scope in limited.nodes[edge.target]["label"]
    assert not limited.nodes[edge.target]["tier0"]

    for tenant_wide in ("/", None):
        whole = graph(tenant_wide)
        assert whole.nodes[f"role:{role}"]["tier0"] or any(item.edge == "can_reset" for item in whole.edges)
        assert any(item.target == f"role:{role}" for item in whole.edges)


def test_an_eligible_role_limited_to_a_unit_is_not_a_route_to_tier0() -> None:
    def paths(scope: str) -> list[dict[str, Any]]:
        schedule = {"id": "e-1", "kind": "role_eligibility_schedule", "principal_id": "u-1", "role_definition_id": USER_ADMIN, "directory_scope_id": scope}
        return analyze_attack_graph(
            {
                "users": _section(_user("u-1")),
                "role_definitions": _role_definitions(),
                "governance_objects": _section(schedule),
                "auth_method_registration_objects": _section({"id": "u-1", "is_mfa_registered": False}),
            }
        )["paths"]

    assert paths("/administrativeUnits/au-1") == []
    assert len(paths("/")) == 1


# --- explorer: completeness ---------------------------------------------------------------------------------------


def _run(tmp_path: Path, ledger: dict[str, str], **manifest: Any) -> Path:
    run = tmp_path / "run"
    (run / "normalized").mkdir(parents=True)
    (run / "reports").mkdir()
    rows = [{"collector": name, "coverage_status": status, "item_count": 1} for name, status in ledger.items()]
    (run / "normalized" / "coverage_ledger.json").write_text(json.dumps({"records": rows}), encoding="utf-8")
    (run / "run-manifest.json").write_text(
        json.dumps({"selected_collectors": list(ledger), "mode": "offline", "platform": "m365", **manifest}), encoding="utf-8"
    )
    pack = {"summary": {"risk": {"score": 0, "grade": "clean"}}, "findings": [], "attack_graph": {"node_count": 4, "edge_count": 3}}
    (run / "reports" / "report-pack.json").write_text(json.dumps(pack), encoding="utf-8")
    return run


def test_routes_are_not_called_clear_when_only_identity_was_selected(tmp_path: Path) -> None:
    evaluation = build_explorer_data(_run(tmp_path, {"identity": "complete"}))["route_evaluation"]

    assert evaluation["state"] == "not_evaluated"
    for name in ("app_consent", "app_credentials", "directory_relationships", "identity_governance", "auth_methods"):
        assert name in evaluation["reason"]
    assert set(rule_evidence_collectors("attack_path.app_owner_to_tier0")) <= set(_GRAPH_COLLECTORS)


@pytest.mark.parametrize(("status", "state"), [("blocked_permission", "partial"), ("not_applicable", "evaluated_empty")])
def test_identity_governance_is_tolerated_only_when_it_does_not_apply(tmp_path: Path, status: str, state: str) -> None:
    ledger = {**dict.fromkeys(_GRAPH_COLLECTORS, "complete"), "identity_governance": status}

    assert build_explorer_data(_run(tmp_path, ledger))["route_evaluation"]["state"] == state


def test_a_found_route_does_not_hide_an_incomplete_graph() -> None:
    collectors = [{"collector": name, "status": "verified", "reason": ""} for name in _GRAPH_COLLECTORS]
    blocked = [{**row, "status": "not_verified", "reason": "Missing permission"} if row["collector"] == "app_consent" else row for row in collectors]
    graph, routes = {"node_count": 4, "edge_count": 3}, [{"kind": "route"}]

    whole, cut = _route_evaluation(routes * 5, collectors, graph), _route_evaluation(routes, blocked, graph)

    assert whole["state"] == cut["state"] == "routes"
    assert whole["reason"] == "" and "app_consent" in cut["reason"]
    assert "not comparable" in _paths_note({"route_evaluation": whole}, {"route_evaluation": cut})
    assert "from 5 to 5" not in _paths_note({"route_evaluation": whole}, {"route_evaluation": whole})


def test_a_refused_or_cut_section_is_a_limitation_and_makes_the_run_partial(tmp_path: Path) -> None:
    gaps = [
        {"collector": "intune", "section": "windowsProtectionStates", "status": "partial", "reason": "fanout_limit", "rows_collected": 100, "fanout_total": 150},
        {"collector": "intune_depth", "section": "windowsQualityUpdateProfiles", "status": "failed", "reason": "read_failed", "rows_collected": 0},
    ]
    run = _run(tmp_path, {"intune": "complete", "intune_depth": "complete"}, coverage_gaps=[{"section_gaps": gaps}])

    data = build_explorer_data(run)
    rows = {row["collector"]: row for row in data["collectors"]}

    assert rows["intune"]["status"] == "verified"
    assert "windowsProtectionStates" in rows["intune"]["limitations"][0] and "100 of 150" in rows["intune"]["limitations"][0]
    assert "windowsQualityUpdateProfiles" in rows["intune_depth"]["limitations"][0]
    assert any("2 of 2 selected collectors not read in full" in banner["title"] for banner in data["banners"])


@pytest.mark.parametrize("platform", ["m365", "google_workspace"])
def test_a_run_limited_without_a_preset_is_marked_as_limited(tmp_path: Path, platform: str) -> None:
    selected = ("exchange_policy", "security", "identity") if platform == "m365" else ("google_directory",)
    data = build_explorer_data(_run(tmp_path, dict.fromkeys(selected, "complete"), platform=platform))

    assert data["coverage"]["selected"] == len(selected) and data["coverage"]["not_selected"] > 0
    if platform == "google_workspace":
        assert data["coverage"]["all"] == len(REGISTRY)
    assert any(banner["title"] == "Limited run" for banner in data["banners"])
    assert data["action"] != "Keep the quarterly re-audit."
    assert {row["reason"] for row in data["collectors"] if row["status"] == "not_selected"} <= {"Not selected for this run", "Not selected for this run; opt-in, off by default"}


def test_an_older_google_run_lists_the_google_collectors_it_left_out(tmp_path: Path) -> None:
    rows = _collector_rows(tmp_path, {"selected_collectors": ["google_directory"]}, {"platform": "google_workspace"})
    assert {row["collector"] for row in rows} == set(REGISTRY)


def test_a_run_that_records_no_selection_is_not_called_limited(tmp_path: Path) -> None:
    assert _collector_rows(tmp_path, {}, {}) == []


def test_lost_findings_are_not_summarised_as_a_clean_run(tmp_path: Path) -> None:
    run = _run(tmp_path, {"identity": "complete"})
    pack_path = run / "reports" / "report-pack.json"
    pack = json.loads(pack_path.read_text(encoding="utf-8"))
    del pack["findings"]
    pack_path.write_text(json.dumps(pack), encoding="utf-8")

    data = build_explorer_data(run)

    assert data["findings_source"] == "missing"
    assert "no finding count is known" in data["verdict"]


# --- explorer: the rendered page ----------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def demo_bundle(tmp_path_factory: pytest.TempPathFactory) -> str:
    root = tmp_path_factory.mktemp("explorer")
    assert run_offline(DEMO, root, "example", "run", as_of=DEMO_AS_OF) == 0
    return json.dumps(build_explorer_bundle([root / "example-run"]), default=str)


def _render(tmp_path: Path, bundle: dict[str, Any], view: str) -> str:
    data = tmp_path / f"{view}.json"
    data.write_text(json.dumps(bundle), encoding="utf-8")
    done = subprocess.run(
        [str(NODE), str(HARNESS), str(SCRIPT), str(data), view, "0"],
        capture_output=True, text=True, timeout=60, check=False, cwd=tmp_path,
    )
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)[f"view-{view}"]


def _two_owners_of_one_app() -> dict[str, Any]:
    return {
        "users": _section(_user("u-1"), _user("u-2")),
        "service_principals": _section({"id": "sp-1", "display_name": "Example App", "app_id": "app-1"}),
        "app_owner_edges": _section(
            *({"id": f"o-{user}", "owner_id": user, "target_type": "service_principal", "target_id": "sp-1"} for user in ("u-1", "u-2"))
        ),
        "application_consents": _section(
            {
                "id": "grant-1",
                "source_name": "servicePrincipalAppRoleAssignments",
                "app_role_id": ROLE_MANAGEMENT_RW,
                "principal_id": "sp-1",
                "principal_type": "ServicePrincipal",
            }
        ),
    }


@needs_node
def test_cutting_one_owners_link_is_not_said_to_close_the_other_owners_route(demo_bundle: str, tmp_path: Path) -> None:
    bundle = json.loads(demo_bundle)
    (path,) = _attack_paths(analyze_attack_graph(_two_owners_of_one_app())["paths"])
    assert path["break_index"] == 0 and path["also"] == ["u-2@example.com"]
    bundle["runs"][0]["attack_paths"] = [path]

    own_link = _render(tmp_path, bundle, "paths")
    assert "This cut does not close the routes from u-2@example.com" in own_link
    assert "The same cut also applies" not in own_link

    path["break_index"] = 1
    assert "The same cut also applies to routes from u-2@example.com" in _render(tmp_path, bundle, "paths")


@needs_node
def test_a_route_list_from_an_incomplete_graph_says_so(demo_bundle: str, tmp_path: Path) -> None:
    bundle = json.loads(demo_bundle)
    run = bundle["runs"][0]
    assert run["attack_paths"]
    run["route_evaluation"] = {"state": "routes", "reason": "app_consent was not selected.", "route_count": 1, "sequence_count": 0}
    assert "This list of routes is incomplete app_consent was not selected." in _render(tmp_path, bundle, "paths")

    run["route_evaluation"]["reason"] = ""
    assert "This list of routes is incomplete" not in _render(tmp_path, bundle, "paths")


@needs_node
@pytest.mark.parametrize("state", ["missing", "unreadable"])
def test_lost_findings_are_never_shown_as_no_findings(demo_bundle: str, tmp_path: Path, state: str) -> None:
    bundle = json.loads(demo_bundle)
    bundle["runs"][0].update(findings=[], findings_source=state, open_count=0, open_counts={}, accepted_count=0, counts={})

    for view in ("overview", "findings"):
        text = _render(tmp_path, bundle, view)
        assert "Findings not available" in text and f"is {state}, so no finding count is known" in text
        for clear in ("No open findings", "Nothing to fix", "No findings in what was checked", "collectors ran"):
            assert clear not in text, (view, clear)


@pytest.mark.parametrize(
    ("scopes", "verdict"),
    [(["/"], "enforced"), (["/administrativeUnits/au-1"], "not_enforced"), (["/administrativeUnits/au-1", "/"], "enforced"), ([None], "unknown")],
)
def test_a_role_policy_reaches_only_an_administrator_who_holds_the_role_for_the_whole_tenant(scopes: list[str | None], verdict: str) -> None:
    held = [{"role_definition_id": EXCHANGE_ADMIN, "route": "direct_active", **({} if scope is None else {"scope": scope})} for scope in scopes]
    row = {"kind": "effective_admin", "counted": True, "principal_id": ADMIN, "is_guest": False, "roles": held}
    other = {**row, "principal_id": "u-other", "roles": [{"role_definition_id": GLOBAL_ADMIN, "route": "direct_active", "scope": "/"}]}
    answer = _admin(_policy(users=_roles(GLOBAL_ADMIN, EXCHANGE_ADMIN)), scope=_scope_of([row, other]))

    assert answer["verdict"] == verdict
    assert ("administrative unit" in answer["basis_summary"]) is (verdict == "not_enforced")
    # A policy for all users does not depend on how the role is held.
    assert _admin(_policy(), scope=_scope_of([row, other]))["verdict"] == "enforced"
