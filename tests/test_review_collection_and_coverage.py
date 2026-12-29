"""A read that was refused, skipped, malformed or never made is not reported as complete, clear or verified."""
from __future__ import annotations

import json
import os
import stat
import time
from pathlib import Path
from typing import Any

import pytest
import requests
from graph_fakes import ASSIGN_ALL, RING, FakeGraph, load, rule_statuses, run_collectors
from support import (
    FAKE_CERTIFICATE_ARGS,
    GRAPH_TEST_TOKEN,
    graph_auth,
    use_fake_certificate,
)

from auditex.compare import reassessment_gap
from auditex.google_workspace import client as google_client
from azure_tenant_audit import cli, exposure_lookup, graph, probe
from azure_tenant_audit import run as engine_run
from azure_tenant_audit.adapters import teams_admin_rest
from azure_tenant_audit.assurance import (
    build_assurance_summary,
    build_coverage_gap_summary,
    build_surface_coverage_map,
)
from azure_tenant_audit.collectors import REGISTRY
from azure_tenant_audit.collectors._endpoint_reads import (
    assignment_fanout,
    input_rows,
    protection_state_fanout,
    read_endpoints,
)
from azure_tenant_audit.collectors.app_credentials import AppCredentialsCollector
from azure_tenant_audit.collectors.base import CollectorResult, run_graph_endpoints
from azure_tenant_audit.collectors.cross_tenant_access import CrossTenantAccessCollector
from azure_tenant_audit.collectors.directory_relationships import (
    DirectoryRelationshipsCollector,
)
from azure_tenant_audit.collectors.power_platform import PowerPlatformCollector
from azure_tenant_audit.collectors.security import SecurityCollector
from azure_tenant_audit.collectors.sharepoint_admin import SharePointAdminCollector
from azure_tenant_audit.config import CollectorConfig
from azure_tenant_audit.dns_lookup import DohClient, DohError
from azure_tenant_audit.evidence_gates import build_evidence_gate_summary
from azure_tenant_audit.graph import GraphClient
from azure_tenant_audit.guarded_io import UnsafeRunFileError
from azure_tenant_audit.offline_replay import (
    replay_collector_status,
    replay_coverage_rows,
)
from azure_tenant_audit.power_bi import PowerBIClient
from azure_tenant_audit.power_platform import PowerPlatformClient
from azure_tenant_audit.private_io import make_private_dirs


@pytest.fixture(autouse=True)
def _no_pauses(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli.run_core, "collector_pause_seconds", lambda _mode: 0)


# ---- output folder ------------------------------------------------------------------------------------------------


def test_a_live_run_creates_its_output_folder_privately_under_umask_002(tmp_path: Path, monkeypatch) -> None:
    out = tmp_path / "new" / "audit-output"
    previous = os.umask(0o002)
    try:
        _rc, run_dir = run_collectors(monkeypatch, out, FakeGraph(), "identity", "--no-probe-first")
    finally:
        os.umask(previous)

    assert (run_dir / "run-manifest.json").exists()
    assert {stat.S_IMODE(path.stat().st_mode) for path in (out, out.parent)} == {0o700}


def test_an_existing_group_writable_output_folder_is_refused_with_the_remedy(tmp_path: Path) -> None:
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o775)

    with pytest.raises(UnsafeRunFileError, match="can be written by other accounts. Run chmod go-w on it") as refusal:
        make_private_dirs(shared)

    assert str(tmp_path) not in str(refusal.value)
    assert stat.S_IMODE(shared.stat().st_mode) == 0o775


# ---- retired command line reads -------------------------------------------------------------------------------------


def test_purview_that_read_nothing_is_a_named_gap_in_the_manifest(tmp_path: Path, monkeypatch) -> None:
    _rc, run_dir = run_collectors(monkeypatch, tmp_path, FakeGraph(), "identity,purview", "--no-probe-first")

    manifest = load(run_dir, "run-manifest.json")
    surface = {row["surface"]: row for row in manifest["surface_coverage"]}["data_protection"]
    assert surface["status"] == "partial"
    (gap,) = [row for row in manifest["coverage_gaps"] if row["surface"] == "data_protection"]
    assert {"retentionLabels", "retentionPolicies", "dlpPolicies"} <= {row["section"] for row in gap["section_gaps"]}
    assert {row["status"] for row in gap["section_gaps"]} == {"skipped"}
    assert "CLI for Microsoft 365 is no longer used" in gap["message"]

    coverage = [row for row in load(run_dir, "normalized/normalization_coverage.json")["records"] if row["collector"] == "purview"]
    assert coverage and "collected" not in {row["collection_status"] for row in coverage}
    ledger = {row["collector"]: row for row in load(run_dir, "normalized/coverage_ledger.json")["records"]}
    assert ledger["purview"]["coverage_status"] == "not_run"


def test_a_retired_collector_is_neither_supported_nor_blocked_by_a_permission() -> None:
    config = CollectorConfig.from_path("configs/collector-definitions.json")
    names = ["exchange", "purview"]
    rows = engine_run.build_capability_matrix_rows(
        auth_context={"token_claims": {}, "delegated_roles": ["Global Reader"]}, selected_collectors=names,
        auditor_profile="global-reader", collector_config=config, permission_hints={},
    )
    results = [REGISTRY[name].run({"plane": "inventory"}) for name in names]
    reconciled = engine_run.reconcile_capability_matrix_rows(
        rows, [{"name": result.name, "status": result.status} for result in results],
        coverage_rows=[row for result in results for row in result.coverage or []],
    )
    for row in (*rows, *reconciled):
        assert (row["status"], row["reason"]) == ("not_applicable", "m365_cli_not_used")
        assert row["missing_permissions"] == [] and row["blocker_kind"] == "none"


def test_a_replayed_purview_skip_is_not_a_complete_read() -> None:
    from azure_tenant_audit.collectors.purview import PurviewCollector

    payload = PurviewCollector().run({"plane": "inventory", "audit_logger": None}).payload
    assert replay_collector_status(replay_coverage_rows("purview", payload)) == "partial"


def test_include_exchange_is_refused_by_name(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as stopped:
        cli.main(["--tenant-name", "acme", "--collectors", "identity", "--include-exchange"])

    assert stopped.value.code == 2
    message = capsys.readouterr().err
    assert "--include-exchange was removed" in message and "exchange_policy" in message


# ---- surfaces and readiness -------------------------------------------------------------------------------------------


def test_a_preflight_blocked_collector_keeps_its_surface_from_reading_complete() -> None:
    rows: list[dict[str, Any]] = [
        {"name": "identity", "status": "ok"},
        {"name": "conditional_access", "status": "skipped", "error_class": "preflight_blocked",
         "cause_error_class": "insufficient_permissions"},
    ]
    surfaces = build_surface_coverage_map(collector_rows=rows)
    by_name = {row["surface"]: row for row in surfaces}

    assert by_name["identity"]["status"] == "partial"
    assert by_name["identity"]["status_counts"] == {"ok": 1, "skipped": 1}
    assert by_name["security"]["status"] == "blocked"
    gaps = {row["surface"]: row for row in build_coverage_gap_summary(surface_coverage=surfaces, collector_rows=rows, coverage_rows=[])}
    assert gaps["identity"]["error_classes"] == ["insufficient_permissions", "preflight_blocked"]
    assert build_assurance_summary(collector_rows=rows, coverage_rows=[])["score"] == 75


def test_a_collector_skipped_for_a_licence_still_leaves_its_surface_complete() -> None:
    rows = [{"name": "identity", "status": "ok"}, {"name": "conditional_access", "status": "skipped", "error_class": "license_required"}]
    assert {row["surface"]: row["status"] for row in build_surface_coverage_map(collector_rows=rows)}["identity"] == "complete"
    rows[1] = {"name": "conditional_access", "status": "pending"}
    assert {row["surface"]: row["status"] for row in build_surface_coverage_map(collector_rows=rows)}["identity"] == "partial"


@pytest.mark.parametrize(("statuses", "gate"), [
    (("failed", "ok"), "partial"),
    (("ok", "failed"), "partial"),
    (("failed", "failed"), "blocked"),
    (("ok", "ok"), "complete"),
])
def test_the_probe_judges_a_collector_by_all_its_reads(tmp_path: Path, monkeypatch, statuses, gate) -> None:
    class _Security:
        name = "security"

        def run(self, _context: Any) -> CollectorResult:
            return CollectorResult(
                name="security", status="ok" if set(statuses) == {"ok"} else "partial", item_count=0, payload={},
                coverage=[
                    {"collector": "security", "type": "graph", "name": name, "endpoint": f"/auditLogs/{name}", "status": status,
                     "item_count": 0, "error_class": None if status == "ok" else "license_required"}
                    for name, status in zip(("signIns", "directoryAudits"), statuses, strict=True)
                ],
            )

    use_fake_certificate(monkeypatch)
    monkeypatch.setattr(probe, "GraphClient", lambda auth, audit_event=None: object())
    monkeypatch.setattr(probe, "_probe_toolchain_statuses", lambda **_: [])
    monkeypatch.setattr(probe, "REGISTRY", {"security": _Security()})
    probe.run_live_probe(probe.ProbeConfig(
        tenant_name="acme", output_dir=tmp_path, tenant_id="t-1", mode="app", surface="security", run_name="p",
        client_id="constructed-app", certificate_path=FAKE_CERTIFICATE_ARGS[1], certificate_thumbprint=FAKE_CERTIFICATE_ARGS[3],
    ))

    run_dir = tmp_path / "acme-p"
    readiness = load(run_dir, "live-readiness.json")
    assert [row["status"] for row in readiness["evidence_gates"]] == [gate]
    assert readiness["can_trust"] == (["security"] if gate == "complete" else [])
    assert load(run_dir, "audit-plan.json")["evidence_gates"] == readiness["evidence_gates"]
    assert len(load(run_dir, "capability-matrix.json")) == 2, "the matrix still lists every read"


def test_a_failed_section_scoped_read_keeps_its_collector_out_of_can_trust() -> None:
    summary = build_evidence_gate_summary(
        selected_collectors=["intune_depth"],
        capability_rows=[{"collector": "intune_depth", "status": "supported_exact_scope"}],
        coverage_rows=[
            {"collector": "intune_depth", "type": "graph", "name": "deviceConfigurations", "status": "ok"},
            {"collector": "intune_depth", "type": "graph", "name": "updateRingAssignments", "status": "failed",
             "section_scoped": True, "error_class": "insufficient_permissions"},
        ],
    )

    assert summary["trust_level"] != "live_verified"
    assert summary["partial_collectors"] == ["intune_depth"] and summary["can_trust"] == []
    assert "updateRingAssignments" in summary["evidence_gates"][0]["reason"]


@pytest.mark.parametrize(("reason", "complete"), [
    ("m365_cli_not_used", False),
    ("ipps_session_not_opened", True),
    ("dlp_licence_not_detected", True),
    ("teams_powershell_not_supported", True),
])
def test_a_read_that_was_never_made_is_not_complete_evidence_and_an_expected_skip_is(reason: str, complete: bool) -> None:
    coverage = [
        {"collector": "ediscovery", "type": "graph", "name": "cases", "status": "ok"},
        {"collector": "ediscovery", "type": "command", "name": "searchList", "status": "skipped", "section_scoped": True,
         "reason": reason},
    ]
    summary = build_evidence_gate_summary(
        selected_collectors=["ediscovery"], coverage_rows=coverage,
        capability_rows=[{"collector": "ediscovery", "status": "supported_exact_scope"}],
    )
    assert summary["can_trust"] == (["ediscovery"] if complete else [])

    matrix = [probe._capability_row_from_coverage("ediscovery", "app", row) for row in coverage]
    (reduced,) = engine_run._probe_collector_rows(matrix, coverage)
    assert reduced["status"] == ("supported_exact_scope" if complete else "partial")


# ---- .netrc -----------------------------------------------------------------------------------------------------------


@pytest.fixture
def sent(tmp_path: Path, monkeypatch) -> list[tuple[requests.PreparedRequest, dict[str, Any]]]:
    """Every request that reaches the wire, with a ``default`` .netrc entry in place. A report path answers a redirect."""
    netrc = tmp_path / "netrc"
    netrc.write_text("default login someone password constructed\n", encoding="utf-8")
    netrc.chmod(0o600)
    monkeypatch.setenv("NETRC", str(netrc))
    seen: list[tuple[requests.PreparedRequest, dict[str, Any]]] = []

    def send(_adapter: Any, request: requests.PreparedRequest, **kwargs: Any) -> requests.Response:
        seen.append((request, kwargs))
        response = requests.Response()
        response.url, response.request = str(request.url), request
        response._content, response._content_consumed = b"{}", True  # type: ignore[attr-defined]
        response.status_code = 302 if "/reports/" in str(request.url) else 200
        if response.status_code == 302:
            response.headers["Location"] = "https://reports.office.com/download?sig=constructed"
        return response

    monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", send)
    return seen


def test_a_netrc_entry_never_replaces_the_graph_token_or_reaches_the_download_host(sent) -> None:
    GraphClient(graph_auth(), _token=GRAPH_TEST_TOKEN).get_content("/reports/getMailboxUsageDetail(period='D30')")

    first, second = (request for request, _kwargs in sent)
    assert first.headers["Authorization"] == f"Bearer {GRAPH_TEST_TOKEN}"
    assert str(second.url).startswith("https://reports.office.com/") and "Authorization" not in second.headers


def test_a_netrc_entry_never_reaches_the_token_endpoint(sent) -> None:
    graph._certificate_exchange_session(7).post("https://login.microsoftonline.com/t-1/oauth2/v2.0/token", data={"a": "b"})

    ((request, kwargs),) = sent
    assert "Authorization" not in request.headers and kwargs["timeout"] == 7


def test_a_netrc_entry_never_replaces_the_sharepoint_or_teams_token(sent) -> None:
    session = SharePointAdminCollector().session_factory()
    session.get("https://example-admin.sharepoint.com/_api/x", headers={"Authorization": "Bearer x"})
    teams_admin_rest._read_attempt("https://api.interfaces.records.teams.microsoft.com/x", "x", time.monotonic() + 30, 1024, {})

    assert [request.headers["Authorization"] for request, _kwargs in sent] == ["Bearer x", "Bearer x"]


def test_a_netrc_entry_never_replaces_the_power_tokens_or_reaches_a_public_lookup(sent) -> None:
    PowerBIClient(token="x").get("/v1/admin/tenantsettings")
    PowerPlatformClient(token="x").get("/providers/Microsoft.BusinessAppPlatform/scopes/admin/environments")
    with pytest.raises(DohError):
        DohClient().query("example.com", "TXT")
    exposure_lookup._watched_session().get("https://lookup.example.com/x")

    assert [request.headers.get("Authorization") for request, _kwargs in sent] == ["Bearer x", "Bearer x", None, None]


@pytest.mark.parametrize(("target", "kept"), [
    ("https://graph.example.com/two", "Bearer x"), ("https://other.example.com/two", None)])
def test_a_netrc_entry_never_joins_a_redirect(sent, monkeypatch, target: str, kept: str | None) -> None:
    answer = requests.adapters.HTTPAdapter.send

    def send(adapter: Any, request: requests.PreparedRequest, **kwargs: Any) -> requests.Response:
        response = answer(adapter, request, **kwargs)
        if str(request.url).endswith("/one"):
            response.status_code = 307
            response.headers["Location"] = target
        return response

    monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", send)
    graph.token_only_session().get("https://graph.example.com/one", headers={"Authorization": "Bearer x"})

    assert [request.headers.get("Authorization") for request, _kwargs in sent] == ["Bearer x", kept]


def test_a_netrc_entry_never_joins_a_google_token_refresh(sent) -> None:
    pytest.importorskip("google.auth")
    google_client._token_request()("https://oauth2.googleapis.com/token", method="POST", body=b"a=b")

    ((request, _kwargs),) = sent
    assert "Authorization" not in request.headers


# ---- comparison -------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(("rule", "log"), [
    ("google.login_suspicious_event", "loginActivities"),
    ("google.admin_privilege_event", "adminActivities"),
])
def test_a_google_event_outside_a_bounded_later_sample_is_not_resolved(rule: str, log: str) -> None:
    finding = {"collector": "google_reports", "rule_id": rule}
    coverage = {"google_reports": {"complete": True, "status": "complete"}}
    bounded = {"bounded_samples": {"records": [{"collector": "google_reports", "list": log}]}}

    assert reassessment_gap(finding, coverage, bounded) == f"rule_inputs:bounded_sample:google_reports.{log}"
    assert reassessment_gap(finding, coverage, {}) is None


# ---- raw sections of refused reads --------------------------------------------------------------------------------------


@pytest.mark.parametrize(("collector", "path"), [
    (AppCredentialsCollector(), "/applications"),
    (AppCredentialsCollector(), "/servicePrincipals"),
    (CrossTenantAccessCollector(), "/policies/crossTenantAccessPolicy"),
    (CrossTenantAccessCollector(), "/policies/crossTenantAccessPolicy/default"),
    (CrossTenantAccessCollector(), "/policies/crossTenantAccessPolicy/partners"),
    (DirectoryRelationshipsCollector(), "/groups"),
    (DirectoryRelationshipsCollector(), "/applications"),
])
def test_a_refused_read_stays_a_failed_read_in_a_replay(collector: Any, path: str) -> None:
    clean = collector.run({"client": FakeGraph()})
    assert replay_collector_status(replay_coverage_rows(collector.name, clean.payload)) == "ok"

    refused = collector.run({"client": FakeGraph(errors={path: (403, "Forbidden")})})
    rows = replay_coverage_rows(collector.name, refused.payload)
    assert replay_collector_status(rows) == "partial"
    assert "insufficient_permissions" in {row["error_class"] for row in rows}


def test_a_replayed_refusal_does_not_pass_the_credential_rules(tmp_path: Path) -> None:
    refused = AppCredentialsCollector().run({"client": FakeGraph(errors={"/applications": (403, "Forbidden")})})
    sample = tmp_path / "sample.json"
    sample.write_text(json.dumps({"app_credentials": refused.payload}), encoding="utf-8")

    cli.run_offline(sample, tmp_path / "out", "acme", "replay")

    statuses = rule_statuses(tmp_path / "out" / "acme-replay")["app_credentials.certificate_expired"]
    assert {status for status, _reason in statuses} == {"not_assessed"}


# ---- replies without their list -----------------------------------------------------------------------------------------


@pytest.mark.parametrize("body", [{}, {"value": None}, {"value": {"id": "x"}}])
@pytest.mark.parametrize("chunked", [True, False])
def test_a_page_without_its_list_fails_a_bounded_read(body: dict[str, Any], chunked: bool) -> None:
    class _Pages:
        def iter_pages(self, _path: str, params: Any = None) -> Any:
            yield body

    _payload, (row,) = run_graph_endpoints(
        "identity", _Pages(), {"users": {"endpoint": "/users", "max_rows": 100}}, None,  # type: ignore[arg-type]
        chunk_writer=(lambda *_args: None) if chunked else None,
    )
    assert row["status"] == "failed" and row["error_class"] == "incomplete_evidence"


@pytest.mark.parametrize("body", [{}, {"value": None}, {"value": {"id": "x"}}])
def test_an_assignment_reply_without_a_list_is_a_failed_read(body: dict[str, Any]) -> None:
    class _Batch:
        def get_batch(self, requests: list[dict[str, Any]]) -> list[dict[str, Any]]:
            return [{"status": 200, "body": body} for _ in requests]

    (read,) = read_endpoints(_Batch(), ["/x/assignments"], rows=True)
    assert (read.status, read.rows, read.error_class) == ("failed", None, "incomplete_evidence")


@pytest.mark.parametrize("batch", [False, True])
@pytest.mark.parametrize("values", [[], [None], [{"id": "assignment"}, None]])
def test_a_first_page_requires_object_members(batch: bool, values: list[Any]) -> None:
    class _Single:
        def get_all(self, endpoint: str, params: dict[str, Any]) -> list[Any]:
            return values

    class _Batch:
        def get_batch(self, requests: list[dict[str, Any]]) -> list[dict[str, Any]]:
            return [{"status": 200, "body": {"value": values}} for _ in requests]

    (read,) = read_endpoints(_Batch() if batch else _Single(), ["/x/assignments"], rows=True)
    if values:
        assert (read.status, read.rows, read.error_class) == ("failed", None, "incomplete_evidence")
    else:
        assert (read.status, read.rows, read.error_class) == ("ok", [], None)


@pytest.mark.parametrize("values", [[], [None], [{"id": "before-malformed"}, None, {"id": "after-malformed"}]])
def test_a_later_page_keeps_only_the_prefix_when_a_member_is_malformed(values: list[Any]) -> None:
    link = "https://graph.microsoft.com/v1.0/x/assignments?$skiptoken=next"

    class _Batch:
        def get_batch(self, requests: list[dict[str, Any]]) -> list[dict[str, Any]]:
            return [{"status": 200, "body": {"value": [], "@odata.nextLink": link}} for _ in requests]

        def iter_items(self, endpoint: str) -> Any:
            assert endpoint == link
            return iter(values)

    (read,) = read_endpoints(_Batch(), ["/x/assignments"], rows=True)
    if values:
        assert (read.status, read.error_class, read.later_page_failed) == ("failed", "incomplete_evidence", True)
        assert read.rows == ([{"id": "before-malformed"}] if len(values) > 1 else [])
    else:
        assert (read.status, read.rows, read.error_class, read.later_page_failed) == ("ok", [], None, False)


@pytest.mark.parametrize("assignments", [False, True])
@pytest.mark.parametrize("conflict", [False, True])
def test_fanout_caps_distinct_eligible_rows_and_keeps_conflicts(assignments: bool, conflict: bool) -> None:
    rows = [{"id": str(index), "displayName": str(index), "deviceName": str(index)} for index in range(100)]
    changed = [{**rows[0], "displayName": "different", "deviceName": "different"}] if conflict else []
    source = {"value": [rows[0], dict(rows[0]), *changed, *rows[1:]]}
    targets = [rows[0], *changed, *rows[1:]][:100]
    requests = []

    class _Client:
        def get_all(self, endpoint: str, params: dict[str, Any]) -> list[Any]:
            requests.append(endpoint)
            return []

        def get_json(self, endpoint: str) -> dict[str, Any]:
            requests.append(endpoint)
            return {}

    options = dict(collector="intune", client=_Client(), name="fanout", endpoint_template="/x/{id}", limit=100)
    if assignments:
        section, coverage = assignment_fanout(
            **options, inputs=input_rows(source, None), endpoint_for=lambda ident: f"/x/{ident}", scope="policies",
        )
        assert [(row["policyId"], row["displayName"]) for row in section["value"]] == [(row["id"], row["displayName"]) for row in targets]
        assert requests == [f"/x/{row['id']}" for row in targets]
    else:
        section, coverage = protection_state_fanout(**options, source=source, run_dir=None, windows_only=lambda row: True)
        assert [(row["deviceId"], row["deviceName"]) for row in section["value"]] == [(row["id"], row["deviceName"]) for row in targets]
        assert requests == [f"/deviceManagement/managedDevices/{row['id']}/windowsProtectionState" for row in targets]
    assert section["collection_truncated"] is conflict
    summary = section["fanout"]
    assert (summary["input_record_count"], summary["fanout_total"], summary["fanout_target_count"], summary["fanout_omitted_count"]) == (
        101 + int(conflict), 100 + int(conflict), 100, int(conflict),
    )
    assert coverage[-1]["status"] == ("partial" if conflict else "ok")


@pytest.mark.parametrize("assignments", [False, True])
def test_fanout_checks_input_rows_beyond_the_cap_before_any_request(assignments: bool) -> None:
    class _NoRequests:
        def get_json(self, *_args: Any, **_kwargs: Any) -> None:
            pytest.fail("unreadable fan-out inputs must stop all requests")

        get_all = get_batch = get_json

    rows = [{"id": str(index)} for index in range(110)]
    source = {"value": [*rows, None]}
    options = dict(collector="intune", client=_NoRequests(), name="fanout", endpoint_template="/x/{id}", limit=100)
    if assignments:
        section, coverage = assignment_fanout(
            **options, inputs=input_rows(source, None), endpoint_for=lambda ident: f"/x/{ident}", scope="policies",
        )
    else:
        section, coverage = protection_state_fanout(**options, source=source, run_dir=None, windows_only=lambda row: True)
    assert section["error_class"] == "incomplete_evidence" and "value" not in section
    (derived,) = coverage
    assert (derived["status"], derived["input_record_count"], derived["fanout_target_count"]) == ("partial", 110, 0)
    assert derived["input_issues"] == [{"code": "invalid_inline_record", "record_index": 110}]


def test_an_unreadable_ring_assignment_does_not_hide_an_overlong_deferral(tmp_path: Path, monkeypatch) -> None:
    late = {**RING, "id": "ring-2", "displayName": "Late ring", "qualityUpdatesDeferralPeriodInDays": 30}

    class _OneUnreadable(FakeGraph):
        def get_batch(self, requests: list[dict[str, Any]]) -> list[dict[str, Any]]:
            replies = super().get_batch(requests)
            return [{"status": 200, "body": {}} if "ring-2/" in request["path"] else reply
                    for request, reply in zip(requests, replies, strict=True)]

    fake = _OneUnreadable(lists={
        "/deviceManagement/deviceConfigurations": [RING, late],
        "/deviceManagement/deviceConfigurations/ring-1/assignments": ASSIGN_ALL,
    })
    _rc, run_dir = run_collectors(monkeypatch, tmp_path, fake, "intune_depth", "--no-probe-first")

    statuses = rule_statuses(run_dir)["intune_depth.update_ring_deferral_excessive"]
    assert {status for status, _reason in statuses} == {"not_assessed"}


@pytest.mark.parametrize("page", [{}, {"value": None}])
def test_a_breach_audit_page_without_its_list_fails_the_stream(page: dict[str, Any]) -> None:
    class _NoList(GraphClient):
        def iter_pages(self, path: str, params: Any = None):  # noqa: ANN201
            yield dict(page)

    client = _NoList(graph_auth(), _token=GRAPH_TEST_TOKEN)
    section, row = SecurityCollector()._breach_audits(
        {"client": client, "breach_audit_activities": ["Consent to application"]}, client, None
    )

    assert [stream["status"] for stream in section["activities"]] == ["failed"]
    assert row["status"] == "failed" and row["error_class"] == "incomplete_evidence"


@pytest.mark.parametrize("properties", [{}, {"definition": None}, {"definition": {}}, {"definition": {"constraints": []}}])
def test_a_dlp_policy_without_a_readable_scope_is_not_tenant_wide(properties: dict[str, Any]) -> None:
    scope = PowerPlatformCollector._dlp_scope({"name": "policy", "properties": {"displayName": "Policy", **properties}})
    assert scope == {"name": "policy", "displayName": "Policy", "environmentType": None}
    whole = PowerPlatformCollector._dlp_scope({"name": "policy", "properties": {"definition": {"constraints": {}}}})
    assert whole["environmentType"] == "AllEnvironments"
