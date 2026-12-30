from __future__ import annotations

from pathlib import Path

from auditex.setup_guide import build_setup_guide
from azure_tenant_audit.config import CollectorConfig, CollectorDefinition
from azure_tenant_audit.diagnostics import load_permission_hints


def test_m365_scope_catalog_merges_definition_and_hint_truth() -> None:
    from azure_tenant_audit.scope_catalog import build_m365_scope_catalog

    config = CollectorConfig(
        collectors={"identity": CollectorDefinition(
            description="Synthetic identity", enabled=True, query_plan=[],
            required_permissions=["Definition.Read.All", "Shared.Read.All", "", " Definition.Read.All ", "Z.Read.All"],
        )},
        default_order=["identity"],
    )
    hints = {"identity": {"graph_scopes": [" A.Hint.Read.All ", "Shared.Read.All", " ", "A.Hint.Read.All", "B.Hint.Read.All"]}}

    catalog = build_m365_scope_catalog(collector_config=config, permission_hints=hints)

    assert catalog["identity"]["required_permissions"] == [
        "Definition.Read.All", "Shared.Read.All", "Z.Read.All", "A.Hint.Read.All", "B.Hint.Read.All",
    ]


def test_every_google_scope_serves_a_call_that_the_client_makes() -> None:
    from auditex.google_workspace.auth import DEFAULT_GOOGLE_SCOPES
    from auditex.google_workspace.collectors import REGISTRY

    calls = {
        "admin.directory.user.readonly": "service.users().list(",
        "admin.directory.group.readonly": "service.groups().list(",
        "admin.directory.domain.readonly": "service.domains().list(",
        "admin.directory.orgunit.readonly": "service.orgunits().list(",
        "admin.directory.rolemanagement.readonly": "service.roles().list(",
        "admin.directory.user.security": "service.tokens().list(",
        "admin.directory.device.mobile.readonly": "service.mobiledevices().list(",
        "admin.directory.device.chromeos.readonly": "service.chromeosdevices().list(",
        "admin.directory.resource.calendar.readonly": "service.resources().calendars().list(",
        "admin.reports.audit.readonly": "service.activities().list(",
        "apps.alerts": "service.alerts().list(",
        "apps.groups.settings": "service.groups().get(",
        "calendar.acls.readonly": "service.acl().list(",
        "calendar.calendarlist.readonly": "service.calendarList().list(",
        "cloud-identity.inboundsso.readonly": "service.inboundSsoAssignments().list(",
        "cloud-identity.policies.readonly": "policies().list(",
        "drive.metadata.readonly": "service.files().list(",
        "drive.readonly": "service.drives().list(",
        "gmail.settings.basic": "settings.getAutoForwarding(",
    }
    asked = {
        scope.removeprefix("https://www.googleapis.com/auth/")
        for collector in REGISTRY.values()
        for scope in (*collector.required_scopes, *getattr(collector, "optional_scopes", ()))
    }
    assert asked == set(calls)
    assert {scope.removeprefix("https://www.googleapis.com/auth/") for scope in DEFAULT_GOOGLE_SCOPES} <= asked
    client = Path("src/auditex/google_workspace/client.py").read_text(encoding="utf-8")
    assert [call for call in calls.values() if call not in client] == []


def test_m365_setup_guide_matches_scope_catalog_aggregate() -> None:
    from azure_tenant_audit.scope_catalog import (
        aggregate_catalog_rows,
        build_m365_scope_catalog,
    )

    payload = build_setup_guide(
        provider="m365",
        auditor_profile="global-reader",
        collector_preset="identity-only",
        tenant_id="contoso.onmicrosoft.com",
    )
    config = CollectorConfig.from_path("configs/collector-definitions.json")
    hints = load_permission_hints(Path("configs/collector-permissions.json"))
    catalog = build_m365_scope_catalog(
        collector_config=config,
        permission_hints=hints,
    )
    aggregate = aggregate_catalog_rows(catalog, payload["selected_collectors"])

    assert payload["graph_permissions"] == aggregate["required_permissions"]
    # The plan names the one role the reader app gets, not every role that could read these collectors.
    assert payload["minimum_role_hints"] == ["Global Reader"]
