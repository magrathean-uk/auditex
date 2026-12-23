"""Collector -> raw bundle -> rule view using the reviewed v3.9.1 fixture.

Constructed rows and pack train and validation rows from v3.9.1;
held-out test and pilot rows excluded. Only constructed parents below are used.
"""
import json
from copy import deepcopy
from pathlib import Path

import pytest
from test_teams_admin_rest import TOKEN, Client, Response, command_reader, connect

from auditex.scuba_projection import PS_SECTIONS, project_run
from azure_tenant_audit.adapters import teams_admin_rest as rest
from azure_tenant_audit.collection_markers import NOT_COLLECTED
from azure_tenant_audit.collectors.teams_policy import TeamsPolicyCollector

FIXTURE = json.loads((Path(__file__).parent / "fixtures/teams-rule-vectors-v39.json").read_text())
PARENTS = {
    "meeting_policies": ("meetingPolicies", "constructed:MS.TEAMS.1.1v1:clear_single"),
    "broadcast_policies": ("broadcastPolicies", "constructed:MS.TEAMS.1.7v2:good_global"),
    "client_configuration": ("clientConfiguration", "constructed:MS.TEAMS.4.1v1:clear_single"),
    "app_policies": ("appPermissionPolicies", "constructed:MS.TEAMS.5.1v2:org_none"),
    "federation_configuration": ("tenantFederationConfiguration", "constructed:MS.TEAMS.2.3v2:clear_single"),
}
FIELDS = {
    "meeting_policies": {"Identity", "AllowAnonymousUsersToStartMeeting", "AllowCloudRecording",
                         "AllowExternalParticipantGiveRequestControl", "AllowPSTNUsersToBypassLobby", "AutoAdmittedUsers"},
    "broadcast_policies": {"Identity", "BroadcastRecordingMode"},
    "client_configuration": {"Identity", "AllowEmailIntoChannel"},
    "app_policies": {"Identity", "DefaultCatalogAppsType", "GlobalCatalogAppsType", "PrivateCatalogAppsType"},
    "federation_configuration": {"Identity", "AllowFederatedUsers", "AllowTeamsConsumer",
                                 "AllowTeamsConsumerInbound", "AllowedDomains", "CustomizeFederation"},
}


def fixture_rows():
    assert FIXTURE["_meta"]["spec_version"] == "3.9.1 FINAL"
    assert FIXTURE["_meta"]["provenance"] == (
        "constructed rows and pack train and validation rows from v3.9.1; held-out test and pilot rows excluded"
    )
    # Choose allowed origins before selecting section rows; keep each vector_id in PARENTS.
    allowed = {row["vector_id"]: row for row in FIXTURE["vectors"]
               if row["vector_id"].split(":", 1)[0] in {"constructed", "pack-train", "pack-validation", "packlic-train"}}
    rows = {section: deepcopy(allowed[vector_id]["sections"][section])
            for section, (_, vector_id) in PARENTS.items()}
    # The service also returns the switch that lets user policies replace the organisation-wide list; the vectors predate it.
    rows["federation_configuration"][0]["CustomizeFederation"] = False
    return rows


def test_skipped_teams_reads_project_as_not_collected(monkeypatch, tmp_path):
    commands = command_reader(monkeypatch)
    result = TeamsPolicyCollector().run({"client": Client(None)})
    (tmp_path / "raw").mkdir()
    (tmp_path / "raw/teams_policy.json").write_text(json.dumps(result.payload))
    (tmp_path / "run-manifest.json").write_text(json.dumps({
        "run_id": "constructed-teams-skip", "platform": "m365",
        "tenant_id": "11111111-1111-4111-8111-111111111111",
        "graph_endpoint": "https://graph.microsoft.com/v1.0",
    }))
    (tmp_path / "collector-coverage.json").write_text(json.dumps({"coverage": result.coverage}))
    projection = project_run(tmp_path, redact=False)
    assert commands.calls == [] and result.status == "ok"
    assert all(projection.rule_sections[section] == NOT_COLLECTED for section in PARENTS)
    assert all(projection.report["sections"][section]["detail"]["error_class"] == "teams_token_unavailable"
               for section in PARENTS)
    assert projection.rule_sections["tenant_app_settings"] == NOT_COLLECTED


def collect_bundle(monkeypatch, tmp_path, failed_operation=None, malformed_operation=None):
    rows = fixture_rows()
    by_operation = {operation: rows[section] for section, (operation, _) in PARENTS.items()}
    if malformed_operation:
        by_operation[malformed_operation][0].pop("Identity")
    responses = [Response(403 if operation == failed_operation else 200,
                          parsed={"value": by_operation[operation]})
                 for operation, _ in TeamsPolicyCollector.command_collectors if operation in rest.TEAMS_READ_PATHS]
    session = connect(monkeypatch, responses)
    commands = command_reader(monkeypatch)
    events = []
    result = TeamsPolicyCollector().run({"client": Client(), "audit_logger": lambda *args: events.append(args)})
    (tmp_path / "raw").mkdir()
    (tmp_path / "raw/teams_policy.json").write_text(json.dumps(result.payload))
    (tmp_path / "run-manifest.json").write_text(json.dumps({
        "run_id": "constructed-teams-join", "platform": "m365",
        "tenant_id": "11111111-1111-4111-8111-111111111111",
        "graph_endpoint": "https://graph.microsoft.com/v1.0",
    }))
    (tmp_path / "collector-coverage.json").write_text(json.dumps({"coverage": result.coverage}))
    (tmp_path / "audit-log.jsonl").write_text("\n".join(json.dumps(event) for event in events))
    assert len(session.calls) == 5 and commands.calls == []
    assert all(TOKEN.encode() not in path.read_bytes() for path in tmp_path.rglob("*") if path.is_file())
    return result, project_run(tmp_path, redact=False), rows


def test_collector_bundle_projects_all_five_sections(monkeypatch, tmp_path):
    result, projection, rows = collect_bundle(monkeypatch, tmp_path)
    assert result.status == "ok"  # The two unsupported command paths are explicit section gaps.
    for section, (operation, _) in PARENTS.items():
        assert result.payload[operation]["status"] == "ok"
        expected = [{key: value for key, value in row.items() if key in FIELDS[section]} for row in rows[section]]
        assert projection.rule_sections[section] == expected
        assert all(set(row) == FIELDS[section] for row in projection.rule_sections[section])
    # App-only certificate run: the unified app settings are a named skip, read by the rules as ScubaGear's
    # certificate-authentication input (M08-T04, tests/test_teams_app_settings.py).
    assert projection.rule_sections["tenant_app_settings"] == [{"CertificateBasedAuth": True, "OrgSettingsRead": False}]
    assert "tenant_app_settings" not in result.payload
    assert set(PS_SECTIONS["meeting_policies"][2]) == FIELDS["meeting_policies"]


@pytest.mark.parametrize("failed_operation", rest.TEAMS_READ_PATHS)
def test_error_never_projects_as_pass(monkeypatch, tmp_path, failed_operation):
    result, projection, _ = collect_bundle(monkeypatch, tmp_path, failed_operation=failed_operation)
    for section, (operation, _) in PARENTS.items():
        if operation == failed_operation:
            assert result.payload[operation]["error_class"] == "command_not_authenticated"
            assert projection.rule_sections[section] == NOT_COLLECTED
        else:
            assert projection.rule_sections[section] != NOT_COLLECTED


@pytest.mark.parametrize("malformed_operation", rest.TEAMS_READ_PATHS)
def test_missing_required_field_is_withheld(monkeypatch, tmp_path, malformed_operation):
    _, projection, _ = collect_bundle(monkeypatch, tmp_path, malformed_operation=malformed_operation)
    section = next(section for section, (operation, _) in PARENTS.items() if operation == malformed_operation)
    assert projection.rule_sections[section] == NOT_COLLECTED
