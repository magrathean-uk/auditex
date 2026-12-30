from __future__ import annotations

from collections import Counter
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from azure_tenant_audit.config import CollectorConfig, CollectorDefinition
from azure_tenant_audit.profiles import get_profile
from azure_tenant_audit.run import build_live_run_plan


def _args(**overrides: Any) -> SimpleNamespace:
    defaults = {
        "tenant_name": "acme",
        "collectors": None,
        "exclude": None,
        "offline": False,
        "sample": "sample.json",
        "run_name": None,
        "top": 50,
        "page_size": 25,
        "auditor_profile": "global-reader",
        "plane": "full",
        "since": None,
        "until": None,
        "collector_preset": "identity-only",
    }
    defaults.update(overrides)
    return SimpleNamespace(**defaults)


def test_run_module_plans_collectors_and_plane_without_graph(tmp_path: Path) -> None:
    config = CollectorConfig(
        collectors={
            "identity": CollectorDefinition(
                description="Identity",
                enabled=True,
                required_permissions=["Directory.Read.All"],
                query_plan=[],
            ),
            "security": CollectorDefinition(
                description="Security",
                enabled=True,
                required_permissions=["SecurityEvents.Read.All"],
                query_plan=[],
            ),
        },
        default_order=["identity", "security"],
    )

    plan = build_live_run_plan(
        _args(),
        output_dir=tmp_path,
        collector_config=config,
        permission_hints={},
        profile=get_profile("global-reader"),
        collector_presets={"identity-only": {"include": ["identity"], "exclude": []}},
    )

    assert plan.selected_collectors == ["identity"]
    assert plan.execution_plane == "export"
    assert not hasattr(plan, "auth_scopes")
    assert plan.run_config.output_dir == tmp_path


def test_the_command_line_default_reads_users_in_pages_of_500(tmp_path: Path) -> None:
    from azure_tenant_audit.cli import build_parser
    from azure_tenant_audit.collectors.identity import IdentityCollector
    from azure_tenant_audit.collectors.licensing import LicensingCollector

    def requested(*flags: str) -> Counter[tuple[str, str, str | None]]:
        args = build_parser().parse_args(["--tenant-name", "acme", "--collectors", "identity,licensing", *flags])
        plan = build_live_run_plan(
            args, output_dir=tmp_path, collector_config=CollectorConfig.from_path("configs/collector-definitions.json"),
            permission_hints={}, profile=get_profile("global-reader"),
        )
        sizes: Counter[tuple[str, str, str | None]] = Counter()

        class _Client:
            def get_json(self, path: str, params: Any = None, full_url: bool = False) -> dict[str, Any]:  # noqa: ARG002
                return {"value": []}

            def get_all(self, path: str, params: Any = None) -> list[dict[str, Any]]:
                if path in {"/users", "/groups"}:
                    sizes[path, params.get("$select", ""), params.get("$top")] += 1
                return []

            def iter_pages(self, path: str, params: Any = None) -> Any:
                yield {"value": self.get_all(path, params)}

        for collector in (IdentityCollector(), LicensingCollector()):
            collector.run({"client": _Client(), "top": plan.run_config.top_items, "page_size": plan.run_config.page_size})
        return sizes

    inventory = ("/users", "id,displayName,userPrincipalName,mail,jobTitle,department,userType,accountEnabled,"
                 "lastPasswordChangeDateTime,createdDateTime,onPremisesImmutableId")
    sign_in = ("/users", "id,signInActivity")
    user_licensing = ("/users", "id,displayName,userPrincipalName,assignedLicenses,licenseAssignmentStates")
    groups = ("/groups", "id,displayName,mail,groupTypes,createdDateTime,isAssignableToRole")
    group_licensing = ("/groups", "id,displayName,assignedLicenses")
    assert requested() == Counter([
        (*inventory, "500"), (*sign_in, "500"), (*user_licensing, "500"), (*groups, "100"), (*group_licensing, "100"),
    ])
    # The user inventory never asks for fewer than 100 rows without an operator limit.
    assert requested("--page-size", "50") == Counter([
        (*inventory, "100"), (*sign_in, "50"), (*user_licensing, "50"), (*groups, "50"), (*group_licensing, "50"),
    ])
