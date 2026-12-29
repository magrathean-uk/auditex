"""api-inventory.json: read-only and no-content-read are observed from audit-log.jsonl, not declared."""
from __future__ import annotations

import errno
import json
from pathlib import Path
from typing import Any

import pytest
from support import GRAPH_TEST_TOKEN, graph_auth, graph_response
from test_finalize_idempotent import _prepare_bundle_for_finalize

from azure_tenant_audit.api_inventory import (
    build_api_call_inventory,
    endpoint_template,
    observe_audit_events,
    read_audit_events,
    with_observed_ledger,
)
from azure_tenant_audit.finalize import finalize_bundle_contract
from azure_tenant_audit.graph import GRAPH_ROOT, GraphClient
from azure_tenant_audit.output import AuditWriter

GUID = "5f7b3a1e-0c4d-4e2b-9a6f-1d2c3b4a5e6f"


def _event(name: str, **details: Any) -> dict[str, Any]:
    return {"ts_utc": "2026-10-22T00:00:00Z", "event": name, "message": "", "details": details}


def _get(url: str, status: int = 200, **extra: Any) -> list[dict[str, Any]]:
    return [
        _event("graph.request.started", method="GET", url=url, attempt=1, params=extra.get("params", {})),
        _event("graph.request.completed", method="GET", url=url, attempt=1, status=status),
    ]


def _inventory(*, calls: list[dict[str, Any]] | None = None, platform: str = "m365") -> dict[str, Any]:
    return build_api_call_inventory(
        platform=platform,
        selected_collectors=["identity"],
        capability_rows=[],
        coverage_rows=calls
        if calls is not None
        else [{"collector": "identity", "name": "users", "endpoint": "/users", "status": "ok", "item_count": 1}],
        data_handling={"plane": "inventory", "read_only": True, "content_reads": False, "write_actions": False},
    )


def test_declared_only_inventory_says_so() -> None:
    inventory = _inventory()

    assert "observed_ledger" not in inventory
    assert inventory["safety"]["observation_basis"] == "coverage_ledger_only"


def test_breach_sweep_sku_read_is_declared_in_valid_bundle(tmp_path: Path) -> None:
    from azure_tenant_audit import cli
    from azure_tenant_audit.collectors.security import SecurityCollector
    from azure_tenant_audit.graph import GraphError
    from azure_tenant_audit.presets import load_collector_presets

    writer, kwargs = _prepare_bundle_for_finalize(tmp_path)
    for metadata in (kwargs["bundle_metadata"], kwargs["run_metadata"]):
        metadata["mode"] = "live"

    class Client:
        def get_all(self, path, params=None):
            writer.log_event("graph.request.started", "GET", {"method": "GET", "url": f"{GRAPH_ROOT}{path}", "attempt": 1, "params": params or {}})
            if path == "/subscribedSkus":
                raise GraphError("Forbidden", status=403)
            return []

    selected = load_collector_presets()["breach-sweep"]["include"]
    assert "security" in selected and "licensing" not in selected
    result = SecurityCollector().run({"client": Client(), **cli._collector_extra("security", {}, None, None)})
    declared = build_api_call_inventory(
        platform="m365", selected_collectors=selected, capability_rows=[], coverage_rows=result.coverage,
        data_handling={"read_only": True},
    )
    path = writer.write_json_artifact("api-inventory.json", declared)
    inventory = json.loads(path.read_text())
    assert inventory["observed_ledger"]["outside_declared"]["count"] == 0
    assert next(row for row in result.coverage if row["endpoint"] == "/subscribedSkus")["status"] == "failed"
    assert result.status == "ok"
    kwargs["bundle_metadata"]["api_inventory_path"] = "api-inventory.json"
    finalize_bundle_contract(**kwargs)
    validation = json.loads((writer.run_dir / "validation.json").read_text())
    assert validation["valid"] is True
    assert not any(issue["code"] == "observed_call_outside_declared" for issue in validation["issues"])


def test_endpoint_template_strips_host_version_query_and_ids() -> None:
    assert endpoint_template(f"{GRAPH_ROOT}/users/{GUID}/mailboxSettings?$select=id") == ("/users/{id}/mailboxSettings", "v1.0")
    assert endpoint_template("https://graph.microsoft.com/beta/deviceManagement/deviceManagementScripts") == (
        "/deviceManagement/deviceManagementScripts",
        "beta",
    )
    assert endpoint_template("/groups/alice@contoso.com/members", default_version=None) == ("/groups/{id}/members", None)
    assert endpoint_template(f"{GRAPH_ROOT}/reports/getMailboxUsageDetail(period='D30')")[0] == "/reports/getMailboxUsageDetail(...)"


def test_ledger_records_methods_endpoints_statuses_and_batch_inner_calls() -> None:
    events = [
        *_get(f"{GRAPH_ROOT}/users"),
        *_get(f"{GRAPH_ROOT}/users?$skiptoken=abc"),
        *_get(f"{GRAPH_ROOT}/users/{GUID}/mailboxSettings", status=403),
        _event(
            "graph.request.started",
            method="POST",
            url=f"{GRAPH_ROOT}/$batch",
            attempt=1,
            params={},
            batch={"size": 2, "methods": ["GET"], "urls": [f"/users/{GUID}/manager", "/groups/g1/owners"]},
        ),
        _event("graph.request.completed", method="POST", url=f"{GRAPH_ROOT}/$batch", attempt=1, status=200),
        _event("graph.token.requested", mode="client_credentials"),
        _event("graph.token.succeeded", status=200),
    ]

    inventory = with_observed_ledger(_inventory(), events)
    ledger = inventory["observed_ledger"]

    graph = ledger["graph"]
    assert graph["methods_seen"] == ["GET", "POST"]  # POST is the /$batch envelope only
    assert graph["data_methods_seen"] == ["GET"]
    assert graph["batch_requests"] == 1 and graph["batch_inner_requests"] == 2
    by_endpoint = {row["endpoint"]: row for row in graph["endpoints"]}
    assert by_endpoint["/users"]["count"] == 2 and by_endpoint["/users"]["statuses"] == {"200": 2}
    assert by_endpoint["/users/{id}/mailboxSettings"]["statuses"] == {"403": 1}
    assert "/users/{id}/manager" in by_endpoint and "/groups/g1/owners" in by_endpoint
    assert ledger["auth"] == {"token_requests": 1, "token_succeeded": 1}
    assert ledger["basis"] == "transport_audit_log"
    assert inventory["safety"]["read_only"] is True and inventory["safety"]["no_content_reads"] is True
    assert inventory["safety"]["observation_basis"] == "transport_audit_log"
    assert inventory["safety"]["observed_methods"] == ["GET"]
    assert inventory["counts"]["observed_graph_requests"] == 4  # HTTP attempts: the batch envelope counts once
    assert inventory["counts"]["observed_graph_endpoints"] == len(graph["endpoints"])


def test_an_observed_write_overrides_a_clean_declaration() -> None:
    declared = _inventory()
    assert declared["safety"]["read_only"] is True
    events = [
        *_get(f"{GRAPH_ROOT}/users"),
        _event("graph.request.started", method="PATCH", url=f"{GRAPH_ROOT}/users/{GUID}", attempt=1, params={}),
    ]

    inventory = with_observed_ledger(declared, events)

    assert inventory["safety"]["read_only"] is False
    assert inventory["safety"]["write_actions"] is True
    assert inventory["safety"]["observed_write_calls"] == [{"method": "PATCH", "endpoint": "/users/{id}"}]
    assert inventory["observed_ledger"]["graph"]["data_methods_seen"] == ["GET", "PATCH"]


def test_a_batch_with_a_non_get_inner_method_or_unrecorded_inner_calls_is_not_read_only() -> None:
    inner_write = _event(
        "graph.request.started",
        method="POST",
        url=f"{GRAPH_ROOT}/$batch",
        attempt=1,
        params={},
        batch={"size": 1, "methods": ["DELETE"], "urls": ["/users/u1"]},
    )
    unrecorded = _event("graph.request.started", method="POST", url=f"{GRAPH_ROOT}/$batch", attempt=1, params={})

    assert with_observed_ledger(_inventory(), [inner_write])["safety"]["read_only"] is False
    unverified = with_observed_ledger(_inventory(), [unrecorded])
    assert unverified["safety"]["read_only"] is False
    assert unverified["observed_ledger"]["graph"]["unverified_batch_requests"] == 1


def test_content_reading_endpoints_and_body_selects_flip_no_content_reads() -> None:
    cases = [
        f"{GRAPH_ROOT}/users/{GUID}/messages",
        f"{GRAPH_ROOT}/users/{GUID}/mailFolders/inbox/messages/AAMkAGI2TG93AAA=",
        f"{GRAPH_ROOT}/users/{GUID}/messages/AAMkAGI2TG93AAA=/attachments",
        f"{GRAPH_ROOT}/drives/{GUID}/items/{GUID}/content",
        f"{GRAPH_ROOT}/users/{GUID}/photo/$value",
        f"{GRAPH_ROOT}/users/{GUID}/events",
        f"{GRAPH_ROOT}/users/{GUID}/onenote/pages",
    ]
    for url in cases:
        inventory = with_observed_ledger(_inventory(), _get(url))
        assert inventory["safety"]["no_content_reads"] is False, url
        assert inventory["safety"]["content_reads"] is True
        assert inventory["safety"]["observed_content_read_calls"], url

    selected = with_observed_ledger(_inventory(), _get(f"{GRAPH_ROOT}/users", params={"$select": "id,displayName,bodyPreview"}))
    assert selected["safety"]["no_content_reads"] is False

    benign = with_observed_ledger(
        _inventory(),
        [
            *_get(f"{GRAPH_ROOT}/admin/serviceAnnouncement/messages"),
            *_get(f"{GRAPH_ROOT}/users/{GUID}/mailboxSettings"),
            *_get(f"{GRAPH_ROOT}/users", params={"$select": "id,userPrincipalName"}),
            *_get(f"{GRAPH_ROOT}/reports/getMailboxUsageDetail(period='D30')"),
        ],
    )
    assert benign["safety"]["no_content_reads"] is True
    assert benign["observed_ledger"]["graph"]["content_read_calls"] == []


def test_a_refused_call_means_the_run_was_not_read_only_but_nothing_was_written() -> None:
    events = [
        *_get(f"{GRAPH_ROOT}/users"),
        _event("graph.request.refused", method="DELETE", url=f"{GRAPH_ROOT}/users/{GUID}", reason="DELETE is not a read method"),
        _event("command.refused", adapter="powershell_graph", command="Remove-Mailbox x", reason="Remove-Mailbox is not on the read allowlist"),
    ]

    inventory = with_observed_ledger(_inventory(), events)

    # The run tried something that is not a read, so it is not read-only; nothing reached the tenant, so no write happened.
    assert inventory["safety"]["read_only"] is False
    assert inventory["safety"]["write_actions"] is False
    assert inventory["safety"]["observed_write_calls"] == []
    assert inventory["safety"]["refused_calls"] == 2
    assert inventory["counts"]["refused_calls"] == 2
    assert inventory["observed_ledger"]["graph"]["refused"][0]["endpoint"] == "/users/{id}"
    assert inventory["observed_ledger"]["commands"]["refused"][0]["adapter"] == "powershell_graph"


def test_each_kind_of_refusal_alone_clears_read_only() -> None:
    graph_only = [_event("graph.request.refused", method="PATCH", url=f"{GRAPH_ROOT}/users/{GUID}", reason="PATCH is not a read method")]
    command_only = [_event("command.refused", adapter="m365_cli", command="m365 login", reason="m365 login does not end in list, get or status")]

    assert with_observed_ledger(_inventory(), graph_only)["safety"]["read_only"] is False
    assert with_observed_ledger(_inventory(), command_only)["safety"]["read_only"] is False
    assert with_observed_ledger(_inventory(), _get(f"{GRAPH_ROOT}/users"))["safety"]["read_only"] is True


def test_an_empty_log_next_to_declared_calls_observed_nothing_so_it_is_not_read_only(tmp_path: Path) -> None:
    from_list = with_observed_ledger(_inventory(), [])
    empty_file = tmp_path / "audit-log.jsonl"
    empty_file.write_text("", encoding="utf-8")
    from_file = with_observed_ledger(_inventory(), read_audit_events(empty_file))

    for inventory in (from_list, from_file):
        assert inventory["observed_ledger"]["log"] == {"readable": True, "malformed_lines": 0, "empty": True}
        assert inventory["safety"]["observation_basis"] == "transport_audit_log"
        assert inventory["safety"]["observed_log_complete"] is False
        assert inventory["safety"]["read_only"] is False
    # A run that declared no call has nothing to observe; an offline replay never observed a transport at all.
    assert with_observed_ledger(_inventory(calls=[]), [])["safety"]["read_only"] is True
    replay = with_observed_ledger(_inventory(), [_event("run.started", mode="offline", sample="s.json")])
    assert replay["safety"]["observation_basis"] == "offline_replay" and replay["safety"]["read_only"] is True


def test_command_events_are_classified_by_the_read_rules_not_trusted() -> None:
    events = [
        _event("command.started", adapter="powershell_graph", command="Get-RemoteDomain '|' Select-Object Name", command_words=["Get-RemoteDomain", "Select-Object"], executable="/usr/bin/pwsh"),
        _event("command.completed", command="Get-RemoteDomain '|' Select-Object Name", status="ok", return_code=0),
        _event("command.started", adapter="m365_cli", command="m365 purview dlp policy list", command_words=["purview", "dlp", "policy", "list"]),
        # A log from a build that did not enforce the allowlist: a write verb was executed.
        _event("command.started", adapter="powershell_graph", command="Remove-Mailbox x", command_words=["Remove-Mailbox"]),
        # Older event without words or adapter: classified from the logged text and the executable.
        _event("command.started", command="m365 spo site remove --url x", executable="/opt/bin/m365"),
    ]

    inventory = with_observed_ledger(_inventory(calls=[]), events)
    commands = inventory["observed_ledger"]["commands"]

    executed = {(row["adapter"], row["command"]): row for row in commands["executed"]}
    assert executed[("powershell_graph", "Get-RemoteDomain Select-Object")]["read_only"] is True
    assert executed[("powershell_graph", "Get-RemoteDomain Select-Object")]["statuses"] == {"ok": 1}
    assert executed[("m365_cli", "purview dlp policy list")]["read_only"] is True
    assert executed[("powershell_graph", "Remove-Mailbox")]["read_only"] is False
    assert executed[("m365_cli", "spo site remove")]["read_only"] is False
    assert {(row["adapter"], row["command"]) for row in commands["write_calls"]} == {
        ("powershell_graph", "Remove-Mailbox"),
        ("m365_cli", "spo site remove"),
    }
    assert inventory["safety"]["read_only"] is False
    assert inventory["counts"]["observed_commands"] == 4


def test_observed_calls_outside_the_declared_set_are_reported() -> None:
    declared = _inventory(
        calls=[
            {"collector": "identity", "name": "users", "endpoint": "/users", "status": "ok"},
            {"collector": "exchange", "type": "command", "name": "domains", "endpoint": "domains", "command": "m365 purview dlp policy list --output json", "status": "ok"},
        ]
    )
    events = [
        *_get(f"{GRAPH_ROOT}/users"),
        *_get(f"{GRAPH_ROOT}/groups"),
        _event("command.started", adapter="m365_cli", command="m365 purview dlp policy list", command_words=["purview", "dlp", "policy", "list"]),
        _event("command.started", adapter="m365_cli", command="m365 tenant info get", command_words=["tenant", "info", "get"]),
    ]

    inventory = with_observed_ledger(declared, events)
    outside = inventory["observed_ledger"]["outside_declared"]

    assert [row["endpoint"] for row in outside["graph"]] == ["/groups"]
    assert [row["command"] for row in outside["commands"]] == ["tenant info get"]
    assert outside["count"] == 2
    assert inventory["safety"]["observed_outside_declared"] == 2
    # Reading outside the declaration is reported; it is not by itself a write.
    assert inventory["safety"]["read_only"] is True


def test_google_runs_are_marked_as_not_instrumented() -> None:
    inventory = with_observed_ledger(_inventory(platform="google_workspace"), [])

    assert inventory["observed_ledger"]["basis"] == "not_instrumented"
    assert inventory["observed_ledger"]["instrumentation"] == {"graph": False, "teams_admin_rest": False, "commands": False, "google_api": False,
                                                                "power_platform": False, "power_bi": False}
    assert inventory["safety"]["observation_basis"] == "coverage_ledger_only"


def test_ledger_is_deterministic_and_ignores_unrelated_events() -> None:
    graph_events = [*_get(f"{GRAPH_ROOT}/users"), *_get(f"{GRAPH_ROOT}/groups")]
    later = [_event("run.completed", overall_status="ok"), _event("contract.validation.passed", valid=True)]

    first = json.dumps(observe_audit_events(graph_events), sort_keys=True)
    second = json.dumps(observe_audit_events([*graph_events, *later]), sort_keys=True)

    assert first == second


def test_read_audit_events_skips_blank_and_malformed_lines(tmp_path: Path) -> None:
    log = tmp_path / "audit-log.jsonl"
    log.write_text('{"event": "a"}\n\nnot json\n[1, 2]\n{"event": "b"}\n', encoding="utf-8")

    assert [row["event"] for row in read_audit_events(log)] == ["a", "b"]
    assert read_audit_events(tmp_path / "missing.jsonl") == []


def test_writer_derives_the_ledger_from_its_own_audit_log(tmp_path: Path) -> None:
    writer = AuditWriter(tmp_path, tenant_name="contoso", run_name="r1")
    # A real client wired to the writer, with a fake session: the ledger sees what the transport did.
    session = type("S", (), {})()
    session.request = lambda method, url, headers=None, timeout=None, **kw: graph_response(200, {"value": [{"id": "1"}]})
    client = GraphClient(graph_auth(), session=session, audit_event=writer.log_event, _token=GRAPH_TEST_TOKEN)  # type: ignore[arg-type]
    client.get_all("/users")
    try:
        client._request("DELETE", f"{GRAPH_ROOT}/users/{GUID}")
    except Exception:  # noqa: BLE001
        pass

    # The caller declares a clean inventory; the writer must still attach what the log shows.
    declared = _inventory()
    path = writer.write_json_artifact("api-inventory.json", declared)

    written = json.loads(path.read_text(encoding="utf-8"))
    assert written["safety"]["observation_basis"] == "transport_audit_log"
    assert written["observed_ledger"]["graph"]["data_methods_seen"] == ["GET"]
    assert written["observed_ledger"]["graph"]["refused_count"] == 1
    assert written["safety"]["read_only"] is False  # a refused DELETE: not read-only, but nothing was written
    assert written["safety"]["write_actions"] is False
    assert [row["endpoint"] for row in written["observed_ledger"]["graph"]["endpoints"]] == ["/users"]
    assert "observed_ledger" not in declared  # the caller's dict is not mutated


@pytest.mark.parametrize("statuses", [(200, 200, 200, 200, 200), (200, 403, 404, 500, 200)])
def test_teams_rest_run_writes_five_gets_and_statuses_without_token(monkeypatch, tmp_path: Path, statuses) -> None:
    from test_teams_admin_rest import TOKEN, Client, Response, command_reader, connect

    from auditex.report_pack import _render_pack_readme
    from auditex.reporting import (
        enterprise_handoff,
        render_api_call_inventory_markdown,
        render_enterprise_handoff_markdown,
    )
    from azure_tenant_audit.adapters.teams_admin_rest import TEAMS_READ_PATHS
    from azure_tenant_audit.collectors.teams_policy import TeamsPolicyCollector

    # All service rows and the certificate token are constructed, with no pack data.
    command_reader(monkeypatch)
    session = connect(monkeypatch, [Response(status) for status in statuses])
    writer = AuditWriter(tmp_path, tenant_name="constructed", run_name="teams-rest")
    result = TeamsPolicyCollector().run({"client": Client(), "audit_logger": writer.log_event})
    declared = build_api_call_inventory(
        platform="m365", selected_collectors=["teams_policy"], capability_rows=[],
        coverage_rows=result.coverage, data_handling={"read_only": True},
    )
    inventory_path = writer.write_json_artifact("api-inventory.json", declared)
    inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
    ledger = inventory["observed_ledger"]["teams_admin_rest"]
    expected = {url: status for (url, _), status in zip(session.calls, statuses, strict=False)}
    assert len(expected) == len(ledger["endpoints"]) == ledger["request_attempts"] == 5
    assert ledger["methods_seen"] == inventory["safety"]["observed_methods"] == ["GET"]
    assert inventory["counts"]["observed_teams_admin_rest_requests"] == 5
    assert inventory["counts"]["observed_teams_admin_rest_endpoints"] == 5
    assert inventory["counts"]["observed_graph_requests"] == 0
    assert inventory["observed_ledger"]["outside_declared"]["count"] == 0
    assert inventory["safety"]["read_only"] is True
    assert inventory["safety"]["no_content_reads"] is True
    assert inventory["safety"]["write_actions"] is False
    assert {row["path"] for row in ledger["endpoints"]} == set(TEAMS_READ_PATHS.values())
    for row in ledger["endpoints"]:
        assert row["method"] == "GET" and row["count"] == 1
        assert row["host"] == "api.interfaces.records.teams.microsoft.com"
        assert row["endpoint"] == f"https://{row['host']}{row['path']}"
        assert row["statuses"] == {str(expected[row["endpoint"]]): 1}
    rest_calls = [call for call in inventory["observed_calls"] if call["name"] in TEAMS_READ_PATHS]
    assert len(rest_calls) == 5
    for call in rest_calls:
        assert call["method"] == "GET" and "command" not in call
        assert call["endpoint"] in expected
        assert call["status"] == ("ok" if expected[call["endpoint"]] == 200 else "failed")
    command_calls = [call for call in inventory["observed_calls"] if call["name"] not in TEAMS_READ_PATHS]
    assert len(command_calls) == 3  # messaging, app setup and the unified app settings (M08-T04)
    assert all(call["method"] == "COMMAND" and call["command"].startswith("Get-") for call in command_calls)
    markdown = render_api_call_inventory_markdown(inventory)
    assert "Observed Teams REST requests: 5" in markdown
    for row in ledger["endpoints"]:
        assert f"| GET | {row['host']} | {row['path']} | 1 | {expected[row['endpoint']]}: 1 |" in markdown
    handoff = enterprise_handoff(writer.run_dir)
    assert handoff["counts"]["observed_teams_admin_rest_requests"] == 5
    assert handoff["selected_collectors"] == ["teams_policy"]
    handoff_path = writer.write_json_artifact("handoff.json", handoff)
    assert json.loads(handoff_path.read_text())["counts"]["observed_teams_admin_rest_requests"] == 5
    for text in (render_enterprise_handoff_markdown(handoff), _render_pack_readme({"source": handoff})):
        assert "- Observed Teams REST requests: 5" in text
        assert TOKEN not in text
    assert TOKEN not in markdown
    assert TOKEN not in json.dumps([result.payload, result.coverage])
    for path in writer.run_dir.rglob("*"):
        if path.is_file():
            assert TOKEN.encode() not in path.read_bytes(), path.name


def test_teams_ledger_counts_retries_and_transport_failures() -> None:
    path = "/Skype.Policy/configurations/TeamsMeetingPolicy"
    events = [
        _event("teams_admin_rest.request", method="GET", host="api.interfaces.records.teams.microsoft.com", path=path, status_code=status)
        for status in (429, 200, None)
    ]
    inventory = with_observed_ledger(_inventory(calls=[]), events)
    teams = inventory["observed_ledger"]["teams_admin_rest"]
    assert teams["request_attempts"] == 3
    assert teams["endpoints"][0]["count"] == 3
    assert teams["endpoints"][0]["statuses"] == {"200": 1, "429": 1, "transport_error": 1}


def test_teams_outside_declared_compares_the_real_host_and_path() -> None:
    path = "/Skype.Policy/configurations/TeamsMeetingPolicy"
    host = "api.interfaces.records.teams.microsoft.com"
    declared = _inventory(calls=[{
        "collector": "teams_policy", "name": "meetingPolicies", "type": "teams_admin_rest",
        "method": "GET", "endpoint": f"https://{host}{path}",
    }])
    events = [
        _event("teams_admin_rest.request", method="GET", host=host, path=path, status_code=200),
        _event("teams_admin_rest.request", method="GET", host="other.invalid", path=path, status_code=403),
        _event("teams_admin_rest.request", method="GET", host=host, path="/unlisted", status_code=404),
    ]
    outside = with_observed_ledger(declared, events)["observed_ledger"]["outside_declared"]
    assert outside["count"] == 2
    assert outside["teams_admin_rest"] == [
        {"method": "GET", "endpoint": f"https://{host}/unlisted"},
        {"method": "GET", "endpoint": f"https://other.invalid{path}"},
    ]


@pytest.mark.parametrize("method", ["POST", "patch", None])
def test_teams_non_get_or_missing_method_cannot_claim_a_read(method) -> None:
    host, path = "api.interfaces.records.teams.microsoft.com", "/Skype.Policy/configurations/TeamsMeetingPolicy"
    inventory = with_observed_ledger(_inventory(calls=[]), [
        _event("teams_admin_rest.request", method="GET", host=host, path=path, status_code=200),
        _event("teams_admin_rest.request", host=host, path=path, status_code=200,
               **({"method": method} if method else {})),
    ])
    observed_method = method.upper() if method else "UNVERIFIED"
    teams = inventory["observed_ledger"]["teams_admin_rest"]
    assert teams["methods_seen"] == sorted(["GET", observed_method])
    assert {row["method"] for row in teams["endpoints"]} == {"GET", observed_method}
    assert len(teams["endpoints"]) == teams["request_attempts"] == 2
    assert teams["write_calls"] == [{"method": observed_method, "endpoint": f"https://{host}{path}"}]
    assert inventory["safety"]["observed_write_calls"] == teams["write_calls"]
    assert inventory["safety"]["observed_methods"] == teams["methods_seen"]
    assert inventory["safety"]["read_only"] is False
    assert inventory["safety"]["write_actions"] is True


@pytest.mark.parametrize("selected,count,shown", [(False, 0, False), (True, 0, True), (False, 1, True)])
def test_teams_summary_line_is_conditional_across_markdown_surfaces(tmp_path: Path, selected, count, shown) -> None:
    from auditex.report_pack import _render_pack_readme
    from auditex.reporting import (
        enterprise_handoff,
        preview_report,
        render_api_call_inventory_markdown,
        render_enterprise_handoff_markdown,
        write_enterprise_handoff_pack,
    )

    writer, finalize_kwargs = _prepare_bundle_for_finalize(tmp_path)
    # Constructed transport events need a transport run's manifest, rather than
    # the helper's offline-replay label. No real client or tenant is contacted.
    for metadata in (finalize_kwargs["bundle_metadata"], finalize_kwargs["run_metadata"]):
        metadata["mode"] = "live"
    writer.log_event("run.started", "Constructed run", {"mode": "live"})
    for _ in range(count):
        writer.log_event("teams_admin_rest.request", "Constructed GET", {
            "method": "GET", "host": "teams.invalid", "path": "/constructed", "status_code": 200,
        })
    inventory = build_api_call_inventory(
        platform="m365", selected_collectors=["teams_policy"] if selected else ["identity"],
        capability_rows=[], coverage_rows=[], data_handling={"read_only": True},
    )
    path = writer.write_json_artifact("api-inventory.json", inventory)
    inventory = json.loads(path.read_text())
    finalize_kwargs["bundle_metadata"]["api_inventory_path"] = "api-inventory.json"
    finalize_bundle_contract(**finalize_kwargs)
    handoff = enterprise_handoff(writer.run_dir)
    assert handoff["counts"]["observed_teams_admin_rest_requests"] == count
    pack = tmp_path / "pack"
    write_enterprise_handoff_pack(writer.run_dir, pack)
    assert json.loads((pack / "handoff.json").read_text())["counts"]["observed_teams_admin_rest_requests"] == count
    for text in (
        render_api_call_inventory_markdown(inventory),
        render_enterprise_handoff_markdown(handoff),
        _render_pack_readme({"source": handoff}),
        preview_report(run_dir=str(writer.run_dir), format_name="md", profile="local")["content"],
        (pack / "README.md").read_text(),
        (pack / "handoff.md").read_text(),
    ):
        assert ("Observed Teams REST requests:" in text) is shown
        if shown:
            assert f"Observed Teams REST requests: {count}" in text


def test_writer_marks_a_run_whose_log_shows_a_write_as_not_read_only(tmp_path: Path) -> None:
    writer = AuditWriter(tmp_path, tenant_name="contoso", run_name="r1")
    writer.log_event("graph.request.started", "x", {"method": "PUT", "url": f"{GRAPH_ROOT}/users/{GUID}", "attempt": 1, "params": {}})

    written = json.loads(writer.write_json_artifact("api-inventory.json", _inventory()).read_text(encoding="utf-8"))

    assert written["safety"]["read_only"] is False
    assert written["safety"]["observed_write_calls"] == [{"method": "PUT", "endpoint": "/users/{id}"}]


def test_finalize_writes_an_observed_ledger_for_an_offline_run(tmp_path: Path) -> None:
    writer, kwargs = _prepare_bundle_for_finalize(tmp_path)
    writer.log_event("run.started", "Offline run started", {"mode": "offline", "sample": "/synthetic/operator/fake-sample.json"})
    finalize_bundle_contract(**kwargs)

    manifest = json.loads((writer.run_dir / "run-manifest.json").read_text(encoding="utf-8"))
    inventory = json.loads((writer.run_dir / manifest["api_inventory_path"]).read_text(encoding="utf-8"))

    ledger = inventory["observed_ledger"]
    assert ledger["source"] == "audit-log.jsonl" and ledger["basis"] == "offline_replay"
    assert ledger["replay"] == {"source_file": "fake-sample.json", "tenant_contact": False}
    assert ledger["graph"]["request_attempts"] == ledger["graph"]["batch_requests"] == ledger["graph"]["batch_inner_requests"] == 0
    assert ledger["graph"]["data_methods_seen"] == []
    assert ledger["teams_admin_rest"]["request_attempts"] == ledger["sharepoint_admin_rest"]["request_attempts"] == 0
    assert ledger["commands"]["executed"] == []
    assert inventory["safety"]["observation_basis"] == "offline_replay"
    assert inventory["safety"]["replay_source"] == "fake-sample.json"
    assert inventory["safety"]["read_only"] is True
    validation = json.loads((writer.run_dir / "validation.json").read_text(encoding="utf-8"))
    assert validation["valid"] is True, validation["issues"]


def test_writer_replaces_a_ledger_the_caller_supplied(tmp_path: Path) -> None:
    writer = AuditWriter(tmp_path, tenant_name="contoso", run_name="r1")
    writer.log_event("graph.request.started", "x", {"method": "DELETE", "url": f"{GRAPH_ROOT}/users/{GUID}", "attempt": 1, "params": {}})
    forged = with_observed_ledger(_inventory(), _get(f"{GRAPH_ROOT}/users"))  # a clean ledger built from a clean log
    assert forged["safety"]["read_only"] is True

    written = json.loads(writer.write_json_artifact("api-inventory.json", forged).read_text(encoding="utf-8"))

    assert written["safety"]["read_only"] is False
    assert written["observed_ledger"]["graph"]["write_calls"] == [{"method": "DELETE", "endpoint": "/users/{id}"}]


# --- bypasses found in review ---------------------------------------------------------------------


def _batch_started(**batch: Any) -> dict[str, Any]:
    return _event("graph.request.started", method="POST", url=f"{GRAPH_ROOT}/$batch", attempt=1, params={}, batch=batch)


@pytest.mark.parametrize(("query", "expected"), [
    ("", False), ("?$select=&$expand=", False), ("?$select=&$select=body", True), ("?$select=body&$select=", True),
    ("?$expand=&$expand=attachments", True), ("?$expand=attachments&$expand=", True),
    ("?$select=id&$select=&$select=body", True), ("?$expand=&$expand=manager&$expand=attachments", True),
])
@pytest.mark.parametrize("batch", [False, True])
def test_repeated_selectors_keep_content_evidence_in_graph_and_batch(query, expected, batch) -> None:
    endpoint = f"/users{query}"
    events = [_batch_started(size=1, methods=["GET"], urls=[endpoint])] if batch else _get(f"{GRAPH_ROOT}{endpoint}")
    inventory = with_observed_ledger(_inventory(), events)
    graph = inventory["observed_ledger"]["graph"]
    assert (graph["request_attempts"], graph["batch_inner_requests"]) == (1, int(batch))
    assert graph["data_methods_seen"] == ["GET"] and inventory["safety"]["read_only"] is True
    assert inventory["safety"]["content_reads"] is expected
    assert len(graph["content_read_calls"]) == int(expected)
    assert graph["write_calls"] == []


@pytest.mark.parametrize(("methods", "endpoint_method"), [
    (["HEAD"], "HEAD"), (["HEAD", "GET"], "UNVERIFIED"), (["GET", "HEAD"], "UNVERIFIED"),
])
def test_batch_observation_does_not_invent_per_endpoint_methods(methods, endpoint_method) -> None:
    urls = ["/users", "/groups"]
    summary = _batch_started(size=len(urls), methods=methods, urls=urls)
    inventory = with_observed_ledger(_inventory(), [summary])
    graph = inventory["observed_ledger"]["graph"]
    assert {(row["endpoint"], row["method"], row["count"]) for row in graph["endpoints"]} == {
        (endpoint, endpoint_method, 1) for endpoint in urls
    }
    assert (graph["request_attempts"], graph["batch_requests"], graph["batch_inner_requests"]) == (1, 1, 2)
    assert graph["methods_seen"] == ["POST"] and graph["data_methods_seen"] == sorted(methods)
    assert graph["write_calls"] == [{"method": "HEAD", "endpoint": "/$batch", "via": "$batch"}]
    assert inventory["safety"]["observed_methods"] == sorted(methods)
    assert inventory["safety"]["read_only"] is False and inventory["safety"]["write_actions"] is True


@pytest.mark.parametrize(("declared", "outside_graph", "outside_commands"), [
    (None, 0, 0),
    ([], 101, 1),
    ([{"method": "COMMAND", "command": "Get-Mailbox"}], 101, 0),
    ([{"method": "GET", "endpoint": "/syntheticResource0"}], 100, 1),
    ([{"method": "GET", "endpoint": "/syntheticResource0"}, {"method": "COMMAND", "command": "Get-Mailbox"}], 100, 0),
])
def test_outside_declared_distinguishes_an_explicit_empty_set_and_keeps_the_listing_cap(declared, outside_graph, outside_commands) -> None:
    events = [entry for i in range(101) for entry in _get(f"{GRAPH_ROOT}/syntheticResource{i}")]
    events.append(_event("command.started", adapter="powershell_graph", command="Get-Mailbox", command_words=["Get-Mailbox"]))
    inventory = _inventory()
    if declared is None:
        inventory.pop("observed_calls")
    else:
        inventory["observed_calls"] = declared
    observed = with_observed_ledger(inventory, events)
    outside = observed["observed_ledger"]["outside_declared"]
    assert outside["count"] == outside_graph + outside_commands
    assert len(outside["graph"]) == min(outside_graph, 100) and len(outside["commands"]) == outside_commands
    assert observed["safety"]["read_only"] is True and observed["safety"]["write_actions"] is False
    assert observed["safety"]["observed_outside_declared"] == outside["count"]


def test_repeated_command_read_only_flags_combine_and_stay_adapter_scoped() -> None:
    def _command(adapter, text, status):
        return [
            _event("command.started", adapter=adapter, command=text, command_words=["Get-Mailbox"]),
            _event("command.completed", adapter=adapter, command=text, status=status),
        ]

    read = _command("powershell_graph", "Get-Mailbox", "ok")
    unrecognised = _command("powershell_graph", "Unrecognised-Command", "failed")
    other = _command("m365dsc", "Get-Mailbox", "ok")
    results = [with_observed_ledger(_inventory(), [*commands, *other]) for commands in ([*read, *unrecognised], [*unrecognised, *read])]
    assert results[0] == results[1]
    observed = results[0]["observed_ledger"]["commands"]
    assert observed["write_calls"] == [{"adapter": "powershell_graph", "command": "Get-Mailbox"}]
    assert [(row["adapter"], row["read_only"], row["count"], row["statuses"]) for row in observed["executed"]] == [
        ("m365dsc", True, 1, {"ok": 1}), ("powershell_graph", False, 2, {"failed": 1, "ok": 1}),
    ]
    assert results[0]["safety"]["read_only"] is False


def test_a_batch_summary_without_methods_is_not_treated_as_get_only() -> None:
    cases = [
        {"size": 1, "methods": [], "urls": ["/users/u1"]},  # methods missing
        {"size": 1, "urls": ["/users/u1"]},  # methods key absent
        {"size": 1, "methods": "GET", "urls": ["/users/u1"]},  # methods of the wrong type
        {"size": 3, "methods": ["GET"], "urls": ["/users/u1"]},  # size and urls disagree
        {"size": 0, "methods": ["GET"], "urls": []},  # nothing recorded
        {"methods": ["GET"], "urls": ["/users/u1"]},  # size absent
    ]
    for batch in cases:
        inventory = with_observed_ledger(_inventory(), [_batch_started(**batch)])
        assert inventory["observed_ledger"]["graph"]["unverified_batch_requests"] == 1, batch
        assert inventory["safety"]["read_only"] is False, batch
        assert inventory["safety"]["observed_log_complete"] is False, batch

    ok = with_observed_ledger(_inventory(), [_batch_started(size=1, methods=["GET"], urls=["/users/u1"])])
    assert ok["observed_ledger"]["graph"]["unverified_batch_requests"] == 0
    assert ok["safety"]["read_only"] is True and ok["safety"]["observed_log_complete"] is True


def test_unverified_batch_urls_are_listed_without_claiming_a_method() -> None:
    inventory = with_observed_ledger(_inventory(), [_batch_started(size=1, methods=[], urls=["/users/u1"])])

    graph = inventory["observed_ledger"]["graph"]
    assert [(row["method"], row["endpoint"]) for row in graph["endpoints"]] == [("UNVERIFIED", "/users/u1")]
    assert graph["data_methods_seen"] == []


def test_malformed_log_lines_are_counted_and_stop_the_run_being_read_only(tmp_path: Path) -> None:
    log = tmp_path / "audit-log.jsonl"
    good = json.dumps(_event("graph.request.started", method="GET", url=f"{GRAPH_ROOT}/users", attempt=1, params={}))
    log.write_text(f"{good}\nnot json\n[1, 2]\n\n{{\"event\": \"graph.request.started\", \"details\": {{\n", encoding="utf-8")

    events = read_audit_events(log)
    inventory = with_observed_ledger(_inventory(), events)

    assert len(events) == 1 and events.malformed_lines == 3 and events.readable is True
    assert inventory["observed_ledger"]["log"] == {"readable": True, "malformed_lines": 3}
    assert inventory["safety"]["malformed_log_lines"] == 3
    assert inventory["safety"]["observed_log_complete"] is False
    assert inventory["safety"]["read_only"] is False


def test_an_unreadable_audit_log_stops_the_run_being_read_only(tmp_path: Path) -> None:
    events = read_audit_events(tmp_path / "missing.jsonl")

    inventory = with_observed_ledger(_inventory(), events)

    assert events.readable is False
    assert inventory["observed_ledger"]["log"]["readable"] is False
    assert inventory["safety"]["read_only"] is False


def test_a_clean_log_and_a_plain_event_list_are_complete(tmp_path: Path) -> None:
    log = tmp_path / "audit-log.jsonl"
    log.write_text(json.dumps(_event("graph.request.started", method="GET", url=f"{GRAPH_ROOT}/users", attempt=1, params={})) + "\n", encoding="utf-8")

    from_file = with_observed_ledger(_inventory(), read_audit_events(log))
    from_list = with_observed_ledger(_inventory(), _get(f"{GRAPH_ROOT}/users")[:1])

    for inventory in (from_file, from_list):
        assert inventory["observed_ledger"]["log"] == {"readable": True, "malformed_lines": 0}
        assert inventory["safety"]["observed_log_complete"] is True
        assert inventory["safety"]["read_only"] is True


@pytest.mark.parametrize(("tail", "read_only"), [
    ('{"event": "graph.request.completed", "message": "x", "details": {"method": "GET", "url": "/us', True),
    ('{"event": "collector.finished", "mess', True),
    ('{"event": "graph.request.started", "message": "x", "details": {"method": "PATCH", "url": "/us', False),
    ('{"event": "graph.request.refused", "message": "x", "details": {"method": "GET", "url": "/us', False),
    ('{"event": "command.started", "message": "x", "deta', False),
    ('{"ts_utc": "2026-10', False),
])
def test_a_log_line_cut_by_an_interrupted_session_is_set_aside_and_judged_on_what_is_left(
    tmp_path: Path, tail: str, read_only: bool
) -> None:
    first = AuditWriter(tmp_path, "contoso", "torn")
    log, index = first.run_dir / "audit-log.jsonl", first.run_dir / "index" / "coverage.jsonl"
    first.write_index_records([{"collector": "identity", "name": "users", "status": "ok"}])
    for path in (log, index):
        with path.open("a", encoding="utf-8") as handle:
            handle.write(tail)

    writer = AuditWriter(tmp_path, "contoso", run_dir=first.run_dir)
    writer.write_index_records([{"collector": "licensing", "name": "skus", "status": "ok"}])
    path = writer.write_json_artifact("api-inventory.json", build_api_call_inventory(
        platform="m365", selected_collectors=[], capability_rows=[], coverage_rows=[], data_handling={}))

    assert [json.loads(line)["collector"] for line in index.read_text(encoding="utf-8").splitlines()] == ["identity", "licensing"]
    kept = [event["details"] for event in read_audit_events(log) if event["event"] == "run.log_line.interrupted"]
    assert {"file": "audit-log.jsonl", "text": tail} in kept and read_audit_events(log).malformed_lines == 0
    inventory = json.loads(path.read_text(encoding="utf-8"))
    assert inventory["observed_ledger"]["log"]["interrupted_lines"] == 1
    assert inventory["safety"]["read_only"] is read_only


def _torn_run(tmp_path: Path, tail: str) -> Path:
    first = AuditWriter(tmp_path, "contoso", "torn")
    first.log_event("graph.request.started", "x", {"method": "GET", "url": f"{GRAPH_ROOT}/users"})
    with (first.run_dir / "audit-log.jsonl").open("a", encoding="utf-8") as handle:
        handle.write(tail)
    return first.run_dir


def _safety_after_resume(run_dir: Path) -> dict[str, Any]:
    AuditWriter(run_dir.parent, "contoso", run_dir=run_dir)
    return with_observed_ledger(_inventory(), read_audit_events(run_dir / "audit-log.jsonl"))["safety"]


@pytest.mark.parametrize("written", [0, 140])
def test_a_full_disk_on_resume_does_not_lose_an_interrupted_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, written: int
) -> None:
    from contextlib import contextmanager

    from azure_tenant_audit import output, private_io

    tail = '{"event": "graph.request.refused", "message": "x", "details": {"method": "POST", "url": "/users/x/revokeSign'
    run_dir = _torn_run(tmp_path, tail)
    write_all, open_private = private_io._write_all, output._open_private

    def full_write(fd: int, data: bytes) -> None:
        write_all(fd, data[:written])
        raise OSError(errno.ENOSPC, "No space left on device")

    @contextmanager
    def full_append(path: Path, mode: str = "w"):
        with open_private(path, mode) as handle:
            class Full:
                def write(self, text: str) -> None:
                    handle.write(text[:written])
                    handle.flush()
                    raise OSError(errno.ENOSPC, "No space left on device")

            yield Full()

    monkeypatch.setattr(private_io, "_write_all", full_write)
    monkeypatch.setattr(output, "_open_private", full_append)
    with pytest.raises(OSError):
        AuditWriter(tmp_path, "contoso", run_dir=run_dir)
    monkeypatch.undo()

    safety = _safety_after_resume(run_dir)
    assert "revokeSign" in (run_dir / "audit-log.jsonl").read_text(encoding="utf-8")
    assert (safety["read_only"], safety["observed_log_complete"], safety["malformed_log_lines"]) == (False, False, 1)


def test_an_index_line_is_cut_only_after_its_copy_is_logged(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from azure_tenant_audit.output import AuditLogger

    run_dir = _torn_run(tmp_path, "")
    index = run_dir / "index" / "coverage.jsonl"
    index.write_text('{"collector": "identity", "na', encoding="utf-8")

    def full(self: AuditLogger, *_: Any) -> None:
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(AuditLogger, "log", full)
    with pytest.raises(OSError):
        AuditWriter(tmp_path, "contoso", run_dir=run_dir)
    assert index.read_text(encoding="utf-8") == '{"collector": "identity", "na'


def test_a_torn_copy_of_an_interrupted_line_counts_as_unreadable(tmp_path: Path) -> None:
    run_dir = _torn_run(tmp_path, '{"event": "run.log_line.interrupted", "message": "x", "details": {"file": "audit-log.jsonl", "te')
    assert _safety_after_resume(run_dir)["read_only"] is False


@pytest.mark.parametrize(("tail", "content", "complete"), [
    # The whole event, without its line break, is judged as any other.
    ('{"event": "graph.request.started", "details": {"method": "GET", "url": "https://graph.microsoft.com/v1.0/users/x/messages/1/$value"}}', True, True),
    ('{"event": "graph.request.started", "details": {"method": "GET", "url": "https://graph.microsoft.com/v1.0/users/x/messages/1/$value", "par', True, False),
    # A URL or a query that is cut off could have asked for content: nothing is claimed about it.
    ('{"event": "graph.request.started", "details": {"method": "GET", "url": "https://graph.microsoft.com/v1.0/users/x/mess', False, False),
    ('{"event": "graph.request.started", "details": {"method": "GET", "url": "https://graph.microsoft.com/v1.0/users", "params": {"$sel', False, False),
    ('{"event": "collector.finished", "mess', False, True),
])
def test_an_interrupted_get_is_checked_for_a_content_read(tmp_path: Path, tail: str, content: bool, complete: bool) -> None:
    safety = _safety_after_resume(_torn_run(tmp_path, tail))

    assert safety["read_only"] is True
    assert (safety["content_reads"], safety["no_content_reads"]) == (content, not content)
    assert safety["observed_log_complete"] is complete


def test_the_writer_reports_malformed_lines_in_the_written_inventory(tmp_path: Path) -> None:
    writer = AuditWriter(tmp_path, tenant_name="contoso", run_name="r1")
    with writer.audit.jsonl_path.open("a", encoding="utf-8") as handle:
        handle.write("{truncated\n")

    written = json.loads(writer.write_json_artifact("api-inventory.json", _inventory()).read_text(encoding="utf-8"))

    assert written["safety"]["malformed_log_lines"] == 1
    assert written["safety"]["read_only"] is False


def test_logged_command_words_that_disagree_with_the_logged_text_are_not_trusted() -> None:
    claims_read = ["Get-Mailbox"]
    cases = [
        # The words say a read; the text ran something else as well.
        ("powershell_graph", claims_read, "Get-Mailbox ';' Remove-Mailbox x"),
        ("powershell_graph", claims_read, "Get-Mailbox '|' Set-Mailbox x"),
        # The words name a cmdlet that is not in the text at all.
        ("powershell_graph", ["Get-Mailbox", "Select-Object"], "Get-Mailbox Name"),
        # m365: the words say `list`; the text says `remove`.
        ("m365_cli", ["spo", "list"], "m365 spo list remove --url x"),
        ("m365_cli", ["spo", "list"], "m365 spo site remove --url x"),
    ]
    for adapter, words, text in cases:
        events = [_event("command.started", adapter=adapter, command=text, command_words=words)]
        inventory = with_observed_ledger(_inventory(calls=[]), events)
        assert inventory["safety"]["read_only"] is False, (adapter, text)
        assert inventory["safety"]["observed_write_calls"], (adapter, text)


def test_consistent_command_words_and_text_stay_read_only() -> None:
    events = [
        _event("command.started", adapter="powershell_graph", command="Get-Mailbox '|' Select-Object Name", command_words=["Get-Mailbox", "Select-Object"]),
        _event("command.started", adapter="m365_cli", command="m365 purview dlp policy list --output json", command_words=["purview", "dlp", "policy", "list"]),
        _event("command.started", adapter="m365dsc", command="Export-M365DSCConfiguration -Components @(AADUser)", command_words=["Export-M365DSCConfiguration"]),
        _event("command.started", adapter="powershell_graph", command_words=["Get-Mailbox"]),  # an older event without text
    ]

    inventory = with_observed_ledger(_inventory(calls=[]), events)

    assert inventory["safety"]["read_only"] is True
    assert inventory["safety"]["observed_write_calls"] == []


def test_skipped_teams_reads_do_not_claim_transport_attempts(monkeypatch, tmp_path):
    from azure_tenant_audit.collectors.teams_policy import TeamsPolicyCollector

    def forbidden_adapter(name):
        raise AssertionError(f"Unexpected Teams adapter: {name}")
    monkeypatch.setattr("azure_tenant_audit.collectors.teams_policy.get_adapter", forbidden_adapter)
    writer = AuditWriter(tmp_path, tenant_name="constructed", run_name="teams-skip")
    writer.log_event("collector.started", "Constructed Teams collector started", {"collector": "teams_policy"})
    result = TeamsPolicyCollector().run({"audit_logger": writer.log_event})
    declared = build_api_call_inventory(
        platform="m365", selected_collectors=["teams_policy"], capability_rows=[],
        coverage_rows=result.coverage, data_handling={"read_only": True},
    )
    path = writer.write_json_artifact("api-inventory.json", declared)
    inventory = json.loads(path.read_text())
    assert inventory["counts"]["observed_commands"] == 0
    assert inventory["counts"]["observed_teams_admin_rest_requests"] == 0
    assert len(inventory["observed_calls"]) == 8
    assert all(row["status"] == "skipped" for row in inventory["observed_calls"])
    assert inventory["safety"]["read_only"] and inventory["safety"]["no_content_reads"]


def test_every_shipped_powershell_command_logged_by_the_adapter_is_read_only_in_the_ledger(monkeypatch) -> None:
    """The logged text is quoted by the redaction; the cross-check must still accept what the adapters really log."""
    import subprocess
    from types import SimpleNamespace

    from azure_tenant_audit.adapters import powershell_graph
    from azure_tenant_audit.adapters.powershell_graph import PowerShellGraphAdapter
    from azure_tenant_audit.collectors.exchange_policy import ExchangePolicyCollector
    from azure_tenant_audit.collectors.teams_policy import TeamsPolicyCollector

    monkeypatch.setattr("subprocess.run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, stdout="[]", stderr=""))
    monkeypatch.setattr("shutil.which", lambda name, *a, **k: f"/usr/bin/{name}")
    bounded_calls = []
    native_calls = []

    def bounded_command(*args, **kwargs):
        bounded_calls.append(True)
        return SimpleNamespace(returncode=0, stdout=b"[]", stderr="", stdout_total=2, stderr_total=0,
                               overflow=False, timed_out=False, duration_ms=0, pid=0)

    def forbidden_native_process(*args, **kwargs):
        native_calls.append(True)
        raise AssertionError("This ledger fixture must not start a native process")

    monkeypatch.setattr(powershell_graph, "_run_bounded", bounded_command)
    monkeypatch.setattr(powershell_graph.subprocess, "Popen", forbidden_native_process)
    events: list[dict[str, Any]] = []
    adapter = PowerShellGraphAdapter()
    commands = [command for _, command in (*ExchangePolicyCollector.command_collectors, *TeamsPolicyCollector.command_collectors)]
    for command in commands:
        adapter.run(command, log_event=lambda event, message, details=None: events.append(_event(event, **(details or {}))))

    inventory = with_observed_ledger(_inventory(calls=[]), events)

    assert inventory["observed_ledger"]["commands"]["write_calls"] == []
    assert all(row["read_only"] for row in inventory["observed_ledger"]["commands"]["executed"])
    assert inventory["counts"]["observed_commands"] == len(commands)
    assert inventory["safety"]["read_only"] is True
    assert bounded_calls == [True]
    assert native_calls == []


@pytest.mark.parametrize("command", [
    "Get-MessageTrace -RecipientAddress 'first-last@example.com'",
    "Search-UnifiedAuditLog -UserIds first-last@example.com",
])
def test_a_hyphenated_address_in_a_read_is_no_write(command: str) -> None:
    events = [_event("command.started", adapter="powershell_graph", command=command, command_words=[command.split()[0]])]
    inventory = with_observed_ledger(_inventory(calls=[]), events)
    assert inventory["observed_ledger"]["commands"]["write_calls"] == []
    assert inventory["safety"]["read_only"] is True and inventory["safety"]["write_actions"] is False


def test_a_write_next_to_an_address_is_still_a_write() -> None:
    command = "Get-MessageTrace -RecipientAddress first-last@example.com;Remove-Mailbox x"
    events = [_event("command.started", adapter="powershell_graph", command=command, command_words=["Get-MessageTrace"])]
    assert with_observed_ledger(_inventory(calls=[]), events)["safety"]["write_actions"] is True
