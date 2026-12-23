"""R018/R014/R075: the reader app is given Global Reader and no other role, so no plan or blocker suggests an
administrator role: each can write, and Privileged Role Administrator can grant Global Administrator."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from auditex.setup_guide import build_setup_guide, render_setup_guide_markdown
from azure_tenant_audit.diagnostics import build_diagnostics

ROOT = Path(__file__).resolve().parents[1]


def _admin_roles(roles: object) -> list[str]:
    return [str(role) for role in roles or [] if "administrator" in str(role).lower()]


def test_shipped_role_hints_name_no_administrator_role() -> None:
    hints = json.loads((ROOT / "configs" / "collector-permissions.json").read_text(encoding="utf-8"))["collector_permissions"]
    offenders = {name: _admin_roles(row.get("minimum_role_hints")) for name, row in hints.items()}
    assert {name: roles for name, roles in offenders.items() if roles} == {}
    assert all(row.get("minimum_role_hints") for row in hints.values()), "every collector names its reader role"


def _hints_with_admin_roles(tmp_path: Path) -> Path:
    path = tmp_path / "collector-permissions.json"
    path.write_text(json.dumps({"collector_permissions": {
        "identity": {"graph_scopes": ["Directory.Read.All"], "minimum_role_hints": ["Global Reader", "Privileged Role Administrator"]},
        "exchange_policy": {"graph_scopes": [], "minimum_role_hints": ["Exchange Reader", "Exchange Administrator"]},
    }}), encoding="utf-8")
    return path


@pytest.mark.parametrize("preset", ["full", None])
def test_setup_guide_names_global_reader_and_no_other_role(preset: str | None) -> None:
    guide = build_setup_guide(provider="m365", auditor_profile="global-reader", collector_preset=preset)
    assert guide["minimum_role_hints"] == ["Global Reader"]
    for row in guide["collector_permissions"]:
        assert row["minimum_role_hints"] == ["Global Reader"], row["collector"]
    section = render_setup_guide_markdown(guide).split("## Directory Role", 1)[1].split("\n## ", 1)[0]
    assert [line for line in section.splitlines() if line.startswith("- ")] == ["- Global Reader"]


def test_no_shipped_hint_names_a_role_that_microsoft_does_not_offer() -> None:
    from azure_tenant_audit.profiles import PROFILES

    hints = json.loads((ROOT / "configs" / "collector-permissions.json").read_text(encoding="utf-8"))["collector_permissions"]
    named = {role for row in hints.values() for role in row["minimum_role_hints"]}
    named |= {role for profile in PROFILES.values() for role in profile.delegated_role_hints}
    assert named == {"Global Reader", "Security Reader", "Reports Reader"}


def test_setup_guide_drops_administrator_roles_from_a_custom_hint_file(tmp_path: Path) -> None:
    guide = build_setup_guide(
        provider="m365", collectors="identity,exchange_policy", permission_hints_path=_hints_with_admin_roles(tmp_path),
    )
    assert guide["minimum_role_hints"] == ["Global Reader"]
    assert all(row["minimum_role_hints"] == ["Global Reader"] for row in guide["collector_permissions"])


def test_blocker_advice_never_recommends_an_administrator_role(tmp_path: Path) -> None:
    hints = json.loads(_hints_with_admin_roles(tmp_path).read_text(encoding="utf-8"))["collector_permissions"]
    results = [
        {"name": "identity", "status": "failed", "error": "403"},
        {"name": "exchange_policy", "status": "partial", "error": None},
    ]
    coverage = [{"collector": "exchange_policy", "name": "acceptedDomain", "status": "failed", "type": "graph", "error_class": "insufficient_permissions"}]
    failures = build_diagnostics(results, coverage, hints, "global-reader")
    assert failures
    for failure in failures:
        roles = failure["recommendations"].get("recommended_roles")
        assert roles, failure
        assert _admin_roles(roles) == [], failure
        assert _admin_roles(failure["recommendations"].get("profile_role_hints")) == []


def test_only_reader_roles_survive_a_custom_hint_file(tmp_path: Path) -> None:
    """Review round 1: a write-capable role whose name lacks 'Administrator' is dropped too."""
    path = tmp_path / "collector-permissions.json"
    path.write_text(json.dumps({"collector_permissions": {
        "exchange_policy": {"graph_scopes": [], "minimum_role_hints": [
            "Exchange Reader", "Application Mail.ReadWrite", "Recipient Management", "Organization Management", "Global Reader",
        ]},
    }}), encoding="utf-8")
    guide = build_setup_guide(provider="m365", collectors="exchange_policy", permission_hints_path=path)
    assert guide["minimum_role_hints"] == ["Global Reader"]
    hints = json.loads(path.read_text(encoding="utf-8"))["collector_permissions"]
    failures = build_diagnostics([{"name": "exchange_policy", "status": "failed", "error": "403"}], [], hints, "global-reader")
    assert failures[0]["recommendations"]["recommended_roles"] == ["Exchange Reader", "Global Reader"]
