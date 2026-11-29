"""Google Workspace breach sweep (B5): the pinned breach event read and the three google.breach_* rules."""
from __future__ import annotations

import json
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from auditex.google_workspace.client import BREACH_ADMIN_EVENTS, GoogleWorkspaceClient
from auditex.google_workspace.collectors import (
    PRESETS,
    REGISTRY,
    GoogleBreachEventsCollector,
    minimise_breach_activity,
    replay_scuba_payload,
)
from auditex.google_workspace.run import run_google_offline
from azure_tenant_audit import breach

AS_OF = datetime(2026, 11, 29, 12, 0, tzinfo=UTC)
MAIL = "https://mail.google.com/"
CALENDAR = "https://www.googleapis.com/auth/calendar.readonly"


def _activity(name, *parameters, time="2026-11-20T10:00:00.000Z"):
    built = [{"name": key, **({"multiValue": value} if isinstance(value, list) else {"value": value})}
             for key, value in parameters]
    return {"id": {"time": time, "customerId": "C0123abc"}, "actor": {"email": "boss@example.com"},
            "events": [{"name": name, "parameters": built}]}


def _authorise(client_id, scopes, time="2026-11-20T10:00:00.000Z"):
    return _activity("AUTHORIZE_API_CLIENT_ACCESS", ("API_CLIENT_NAME", client_id), ("API_SCOPES", scopes), time=time)


def _remove(client_id, time):
    return _activity("REMOVE_API_CLIENT_ACCESS", ("API_CLIENT_NAME", client_id), time=time)


def _sample(events, users=(), grants=()):
    return {
        "google_directory": {"users": {"value": list(users)}, "oauthGrants": {"value": list(grants)}},
        "google_breach_events": {"breachEvents": {
            "value": events, "window_start": "2026-06-01T00:00:00Z", "window_end": "2026-11-29T00:00:00Z"}},
    }


def _findings(tmp_path, sample, window=30):
    tmp_path.mkdir(exist_ok=True)
    path = tmp_path / "sample.json"
    path.write_text(json.dumps(sample))
    out = tmp_path / "out"
    run_google_offline(sample_path=path, tenant_name="Example", out=out, run_name=None, domain=None, customer_id=None,
                       breach_window_days=window, as_of=AS_OF)
    run_dir = next(out.iterdir())
    path = run_dir / "findings" / "findings.json"  # a run with no findings writes no file
    payload = json.loads(path.read_text()) if path.exists() else []
    rows = payload if isinstance(payload, list) else payload.get("findings", [])
    return run_dir, [row for row in rows if row["rule_id"].startswith("google.breach_")]


def test_the_collector_is_registered_pinned_and_in_the_preset() -> None:
    assert isinstance(REGISTRY["google_breach_events"], GoogleBreachEventsCollector)
    assert "google_breach_events" in PRESETS["breach-sweep"]
    assert set(BREACH_ADMIN_EVENTS) == {
        "AUTHORIZE_API_CLIENT_ACCESS", "REMOVE_API_CLIENT_ACCESS", "GRANT_ADMIN_PRIVILEGE", "ASSIGN_ROLE"}
    assert REGISTRY["google_breach_events"].required_scopes == REGISTRY["google_setting_events"].required_scopes
    with pytest.raises(ValueError):
        GoogleWorkspaceClient(object(), customer_id="C0123abc").list_admin_setting_events("DELETE_USER")


def test_minimiser_keeps_only_named_parameters_and_is_idempotent() -> None:
    item = _authorise("1234", [CALENDAR, MAIL])
    item["events"][0]["parameters"].append({"name": "OLD_VALUE", "value": "boss@example.com"})
    kept = minimise_breach_activity(item)
    assert kept == {"event_time": "2026-11-20T10:00:00.000Z", "events": [{"name": "AUTHORIZE_API_CLIENT_ACCESS", "event_parameters": [
        {"name": "API_CLIENT_NAME", "value": "1234"}, {"name": "API_SCOPES", "multi_value": [MAIL, CALENDAR]}]}]}
    assert minimise_breach_activity(kept) == kept
    assert "boss@example.com" not in json.dumps(kept)
    comma = _activity("AUTHORIZE_API_CLIENT_ACCESS", ("API_CLIENT_NAME", "1"), ("API_SCOPES", f"{MAIL},{CALENDAR}"))
    assert minimise_breach_activity(comma)["events"][0]["event_parameters"][1]["multi_value"] == [MAIL, CALENDAR]
    assert minimise_breach_activity(_activity("DELETE_USER", ("USER_EMAIL", "a@example.com"))) is None
    assert minimise_breach_activity(_activity("ASSIGN_ROLE", ("ROLE_NAME", ""))) is None
    sibling = _remove("1", "2026-11-20T10:00:00Z")
    assert minimise_breach_activity(sibling, "AUTHORIZE_API_CLIENT_ACCESS") is None


def test_replay_marks_an_unreadable_row_and_keeps_the_window() -> None:
    bad = _activity("ASSIGN_ROLE", ("ROLE_NAME", ""))
    out = replay_scuba_payload("google_breach_events", _sample([_authorise("1", [MAIL]), bad])["google_breach_events"])
    section = out["breachEvents"]
    assert len(section["value"]) == 1 and section["error_class"] and section["window_start"] == "2026-06-01T00:00:00Z"


class _Service:
    def __init__(self, pages):
        self.pages, self.calls = pages, []

    def list(self, **kwargs):
        self.calls.append(kwargs)
        return SimpleNamespace(execute=lambda: self.pages.get((kwargs.get("eventName"), kwargs.get("pageToken")), {}))


def test_the_collector_reads_each_stream_once_and_records_the_window() -> None:
    service = _Service({("AUTHORIZE_API_CLIENT_ACCESS", None): {"items": [_authorise("77", [MAIL])]}})
    client = GoogleWorkspaceClient(object(), customer_id="C0123abc")
    client._services["admin", "reports_v1"] = SimpleNamespace(activities=lambda: service)
    result = GoogleBreachEventsCollector().run({"client": client})
    assert result.status == "ok" and result.item_count == 1
    assert {call["eventName"] for call in service.calls} == set(BREACH_ADMIN_EVENTS)
    assert {call["applicationName"] for call in service.calls} == {"admin"} and all(call["userKey"] == "all" for call in service.calls)
    section = result.payload["breachEvents"]
    start, end = (datetime.fromisoformat(section[key].replace("Z", "+00:00")) for key in ("window_start", "window_end"))
    assert start == datetime(2026, 11, 20, 10, tzinfo=UTC) and end > datetime.now(UTC).replace(year=2026, month=1)


def test_dwd_client_authorised_in_window_is_found_with_severity_by_scope(tmp_path) -> None:
    events = [_authorise("111", [MAIL]), _authorise("222", [CALENDAR])]
    run_dir, rows = _findings(tmp_path, _sample(events))
    by_id = {row["id"]: row for row in rows}
    assert by_id["google.breach_dwd_client_authorized:111"]["severity"] == "high"
    assert by_id["google.breach_dwd_client_authorized:222"]["severity"] == "medium"
    assert by_id["google.breach_dwd_client_authorized:111"]["affected_objects"] == ["111"]
    state = json.loads((run_dir / "normalized/google_breach_events.json").read_text())["records"][-1]
    assert state["complete"] is True and state["window_start"] == "2026-06-01T00:00:00Z"


def test_dwd_client_is_clear_when_removed_old_or_outside_the_window(tmp_path) -> None:
    events = [
        _authorise("111", [MAIL]), _remove("111", "2026-11-21T10:00:00Z"),  # removed afterwards
        _authorise("222", [MAIL], time="2026-08-01T10:00:00Z"),  # authorised long before the window
        _authorise("333", [MAIL], time="2026-11-01T10:00:00Z"), _remove("333", "2026-11-05T10:00:00Z"),
    ]
    _, rows = _findings(tmp_path, _sample(events))
    assert rows == []
    _, rows = _findings(tmp_path / "wide", _sample(events), window=200)
    assert [row["id"] for row in rows] == ["google.breach_dwd_client_authorized:222"]


def test_no_event_section_means_no_dwd_finding_and_no_section(tmp_path) -> None:
    sample = _sample([])
    del sample["google_breach_events"]
    run_dir, rows = _findings(tmp_path, sample)
    assert rows == [] and not (run_dir / "normalized/google_breach_events.json").exists()


def test_unregistered_client_with_broad_scope_is_found_but_registered_or_narrow_is_not(tmp_path) -> None:
    grants = [
        {"userKey": "a@example.com", "clientId": "anon-1", "displayText": "Mail Helper", "anonymous": True, "scopes": [MAIL]},
        {"userKey": "b@example.com", "clientId": "anon-1", "displayText": "Mail Helper", "anonymous": True, "scopes": [MAIL]},
        {"userKey": "a@example.com", "clientId": "anon-2", "anonymous": True, "scopes": [CALENDAR]},
        {"userKey": "a@example.com", "clientId": "reg-1", "displayText": "Backup", "anonymous": False, "scopes": [MAIL]},
        {"userKey": "a@example.com", "clientId": "reg-2", "displayText": "Backup", "scopes": [MAIL]},
    ]
    _, rows = _findings(tmp_path, _sample([], grants=grants))
    assert [row["id"] for row in rows] == ["google.breach_unverified_app_broad_scope:anon-1"]
    assert rows[0]["severity"] == "high" and rows[0]["returned_value"]["users"] == 2


def test_super_admin_recent_by_creation_or_grant_but_not_a_long_standing_admin(tmp_path) -> None:
    users = [
        {"id": "u1", "primaryEmail": "new@example.com", "isAdmin": True, "creationTime": "2026-11-25T08:00:00.000Z"},
        {"id": "u2", "primaryEmail": "granted@example.com", "isAdmin": True, "creationTime": "2020-01-01T00:00:00.000Z"},
        {"id": "u3", "primaryEmail": "old@example.com", "isAdmin": True, "creationTime": "2020-01-01T00:00:00.000Z"},
        {"id": "u4", "primaryEmail": "new-user@example.com", "isAdmin": False, "creationTime": "2026-11-25T08:00:00.000Z"},
        {"id": "u5", "primaryEmail": "delegated@example.com", "isAdmin": False, "isDelegatedAdmin": True,
         "creationTime": "2026-11-25T08:00:00.000Z"},
    ]
    events = [
        _activity("GRANT_ADMIN_PRIVILEGE", ("USER_EMAIL", "granted@example.com"), time="2026-11-27T09:00:00Z"),
        _activity("ASSIGN_ROLE", ("ROLE_NAME", "Help Desk Admin"), ("USER_EMAIL", "old@example.com"), time="2026-11-27T09:00:00Z"),
        _activity("GRANT_ADMIN_PRIVILEGE", ("USER_EMAIL", "gone@example.com"), time="2026-11-27T09:00:00Z"),
    ]
    _, rows = _findings(tmp_path, _sample(events, users=users))
    assert sorted(row["id"] for row in rows) == [
        "google.breach_super_admin_recent:u1", "google.breach_super_admin_recent:u2"]
    reasons = {row["id"]: row["returned_value"]["reasons"] for row in rows}
    assert reasons["google.breach_super_admin_recent:u1"] == ["account_created"]
    assert reasons["google.breach_super_admin_recent:u2"] == ["super_admin_granted"]
    super_role = [_activity("ASSIGN_ROLE", ("ROLE_NAME", "_SEED_ADMIN_ROLE"), ("USER_EMAIL", "old@example.com"), time="2026-11-27T09:00:00Z")]
    _, rows = _findings(tmp_path / "role", _sample(super_role, users=users))
    assert "google.breach_super_admin_recent:u3" in {row["id"] for row in rows}


def test_the_rules_are_registered_for_gws_and_listed_in_the_catalogue() -> None:
    listed = {rule for signal in breach.catalogue("gws") for rule in signal["rule_ids"]}
    assert listed == {"google.breach_dwd_client_authorized", "google.breach_unverified_app_broad_scope",
                      "google.breach_super_admin_recent"}
    from auditex.google_workspace import findings

    metadata = findings.google_rule_metadata()
    assert listed <= set(metadata) and all(metadata[rule]["framework_mappings"] for rule in listed)
