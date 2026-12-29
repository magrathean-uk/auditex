"""Google Workspace breach sweep (B5): the pinned breach event read and the three google.breach_* rules."""
from __future__ import annotations

import json
from collections import Counter
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

from auditex.google_workspace.client import BREACH_ADMIN_EVENTS, GoogleWorkspaceClient
from auditex.google_workspace.collectors import (
    BREACH_READ_DAYS,
    PRESETS,
    REGISTRY,
    GoogleBreachEventsCollector,
    breach_streams,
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


def _streams(start="2026-06-01T00:00:00Z", end="2026-11-29T12:00:00Z", **status):
    """The collector's per-stream outcomes over the shared bounds; ``status`` overrides one event's status."""
    return [{"event": name, "status": status.get(name, "ok"), "collection_truncated": False, "window_start": start,
             "window_end": end} for name in BREACH_ADMIN_EVENTS]


def _sample(events, users=(), grants=(), start="2026-06-01T00:00:00Z", end="2026-11-29T12:00:00Z", **status):
    return {
        "google_directory": {"users": {"value": list(users)}, "oauthGrants": {"value": list(grants)}},
        "google_breach_events": {"breachEvents": {
            "value": events, "window_start": start, "window_end": end, "streams": _streams(start, end, **status)}},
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
    assert Counter(call["eventName"] for call in service.calls) == Counter({
        "AUTHORIZE_API_CLIENT_ACCESS": 1, "REMOVE_API_CLIENT_ACCESS": 1, "GRANT_ADMIN_PRIVILEGE": 1, "ASSIGN_ROLE": 1,
    })
    assert {call["applicationName"] for call in service.calls} == {"admin"} and all(call["userKey"] == "all" for call in service.calls)
    section = result.payload["breachEvents"]
    start, end = (datetime.fromisoformat(section[key].replace("Z", "+00:00")) for key in ("window_start", "window_end"))
    assert end - start == timedelta(days=BREACH_READ_DAYS) and abs(end - datetime.now(UTC)) < timedelta(minutes=5)
    # every stream asks Reports for the same explicit bounds, and the section records those bounds, not event times
    assert {(call["startTime"], call["endTime"]) for call in service.calls} == {(section["window_start"], section["window_end"])}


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


def _admin(uid, created, email=None, **extra):
    row = {"id": uid, "primaryEmail": email or f"{uid}@example.com", "isAdmin": True, **extra}
    if created is not _ABSENT:
        row["creationTime"] = created
    return row


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("tied", [False, True])
def test_super_admin_finding_cites_its_latest_grant_by_actual_time(tmp_path, reverse, tied) -> None:
    user_email = "granted@example.com"
    latest = "2026-11-27T08:00:00-03:00"
    runner_up = "2026-11-27T11:00:00Z" if tied else "2026-11-27T10:00:00Z"
    events = [
        _activity("GRANT_ADMIN_PRIVILEGE", ("USER_EMAIL", user_email), time="2026-11-27T14:30:00+05:00"),
        _activity("ASSIGN_ROLE", ("USER_EMAIL", user_email), ("ROLE_NAME", "_SEED_ADMIN_ROLE"), time=runner_up),
        _activity("GRANT_ADMIN_PRIVILEGE", ("USER_EMAIL", user_email), time=latest),
        _activity("GRANT_ADMIN_PRIVILEGE", ("USER_EMAIL", user_email), time="2026-11-29T13:00:00Z"),
    ]
    run_dir, (finding,) = _findings(tmp_path, _sample(
        list(reversed(events)) if reverse else events, users=[_admin("u1", "2020-01-01T00:00:00Z", email=user_email)],
        end="2026-11-29T18:00:00Z",
    ))
    assert finding["returned_value"]["granted_at"] == latest
    stored = json.loads((run_dir / "normalized" / "google_breach_events.json").read_text())["records"]
    by_key = {row["key"]: row for row in stored}
    refs = finding["evidence_refs"]
    assert len(refs) == 3 and refs[0]["source_name"] == "google_users"
    assert [ref["source_name"] for ref in refs[1:]] == ["google_breach_events", "google_breach_events"]
    assert [(by_key[ref["record_key"]]["event_time"], by_key[ref["record_key"]]["event"]) for ref in refs[1:]] == [
        (latest, "GRANT_ADMIN_PRIVILEGE"), (runner_up, "ASSIGN_ROLE"),
    ]


_ABSENT = object()


@pytest.mark.parametrize("created", ["garbage", 12345, "2026-13-45T00:00:00Z", "", None, _ABSENT])
def test_a_super_admin_with_an_unreadable_creation_time_and_no_grant_reads_not_assessed(tmp_path, created) -> None:
    users = [_admin("u1", created), _admin("u2", "2020-01-01T00:00:00.000Z")]
    run_dir, rows = _findings(tmp_path, _sample([], users=users))
    assert rows == []
    row = _sweep_row(run_dir, "gws.super_admin")
    assert (row["status"], row["reason"]) == ("not_assessed", "creation_time_unreadable")


def test_a_readable_old_creation_time_with_no_grant_still_reads_clear(tmp_path) -> None:
    users = [_admin("u1", "2020-01-01T00:00:00.000Z"), _admin("u2", "2026-10-01T00:00:00Z")]
    run_dir, rows = _findings(tmp_path, _sample([], users=users))
    assert rows == []
    assert _sweep_row(run_dir, "gws.super_admin")["status"] == "clear"


def test_a_super_admin_with_a_grant_in_the_window_is_a_finding_even_when_creation_time_is_unreadable(tmp_path) -> None:
    users = [_admin("u1", "garbage", email="granted@example.com")]
    events = [_activity("GRANT_ADMIN_PRIVILEGE", ("USER_EMAIL", "granted@example.com"), time="2026-11-27T09:00:00Z")]
    run_dir, rows = _findings(tmp_path, _sample(events, users=users))
    assert [row["id"] for row in rows] == ["google.breach_super_admin_recent:u1"]
    assert rows[0]["returned_value"]["reasons"] == ["super_admin_granted"]
    assert _sweep_row(run_dir, "gws.super_admin")["status"] == "found"


@pytest.mark.parametrize("created", ["2026-11-25T08:00:00.000z", "2026-11-25T08:00:00z"])
def test_a_lower_case_z_creation_time_in_the_window_is_a_finding(tmp_path, created) -> None:
    run_dir, rows = _findings(tmp_path, _sample([], users=[_admin("u1", created)]))
    assert [row["id"] for row in rows] == ["google.breach_super_admin_recent:u1"]
    assert rows[0]["returned_value"]["reasons"] == ["account_created"]
    assert _sweep_row(run_dir, "gws.super_admin")["status"] == "found"


def test_a_delegation_grant_with_a_lower_case_z_event_time_is_a_finding(tmp_path) -> None:
    # The collector accepts a lower-case "z" (RFC 3339), so the rule must read it too, not drop the grant as unreadable.
    _, rows = _findings(tmp_path, _sample([_authorise("111", [MAIL], time="2026-11-20T10:00:00.000z")]))
    assert [row["id"] for row in rows] == ["google.breach_dwd_client_authorized:111"]


def test_a_non_admin_with_an_unreadable_creation_time_is_not_judged(tmp_path) -> None:
    users = [_admin("u1", "2020-01-01T00:00:00.000Z"),
             {"id": "u2", "primaryEmail": "user@example.com", "isAdmin": False, "creationTime": "garbage"}]
    run_dir, rows = _findings(tmp_path, _sample([], users=users))
    assert rows == [] and _sweep_row(run_dir, "gws.super_admin")["status"] == "clear"


def test_the_rules_are_registered_for_gws_and_listed_in_the_catalogue() -> None:
    listed = {rule for signal in breach.catalogue("gws") for rule in signal["rule_ids"]}
    assert listed == {"google.breach_dwd_client_authorized", "google.breach_unverified_app_broad_scope",
                      "google.breach_super_admin_recent", "google.breach_token_authorize_spread",
                      "google.breach_filter_trashes_security_sender"}
    from auditex.google_workspace import findings

    metadata = findings.google_rule_metadata()
    assert listed <= set(metadata) and all(metadata[rule]["framework_mappings"] for rule in listed)


def test_a_breach_event_missing_a_documented_parameter_is_incomplete_not_dropped_or_downgraded() -> None:
    no_client = _activity("AUTHORIZE_API_CLIENT_ACCESS", ("API_SCOPES", [MAIL]))
    no_scopes = _activity("AUTHORIZE_API_CLIENT_ACCESS", ("API_CLIENT_NAME", "9"))
    misspelt = _activity("REMOVE_API_CLIENT_ACCESS", ("API_CLIENT_NAMES", "9"))
    no_email = _activity("GRANT_ADMIN_PRIVILEGE", ("USER", "a@example.com"))
    no_role = _activity("ASSIGN_ROLE", ("USER_EMAIL", "a@example.com"))
    for bad in (no_client, no_scopes, misspelt, no_email, no_role):
        assert minimise_breach_activity(bad) is None
        section = _sample([_authorise("1", [MAIL]), bad])["google_breach_events"]
        out = replay_scuba_payload("google_breach_events", section)["breachEvents"]
        assert out["error_class"] and len(out["value"]) == 1
    service = _Service({("AUTHORIZE_API_CLIENT_ACCESS", None): {"items": [no_scopes]}})
    client = GoogleWorkspaceClient(object(), customer_id="C0123abc")
    client._services["admin", "reports_v1"] = SimpleNamespace(activities=lambda: service)
    result = GoogleBreachEventsCollector().run({"client": client})
    assert result.status == "partial" and any(row["status"] == "partial" and row["error"] for row in result.coverage)


def test_the_window_is_the_requested_bounds_even_on_an_empty_read_and_replay_never_derives_it() -> None:
    client = GoogleWorkspaceClient(object(), customer_id="C0123abc")
    client._services["admin", "reports_v1"] = SimpleNamespace(activities=lambda: _Service({}))
    section = GoogleBreachEventsCollector().run({"client": client}).payload["breachEvents"]
    assert section["value"] == [] and section["window_end"] > section["window_start"]
    assert section["window_start"] == (datetime.fromisoformat(section["window_end"].replace("Z", "+00:00"))
                                       - timedelta(days=BREACH_READ_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
    saved = {"value": [_authorise("1", [MAIL])]}  # an old sample with events and no bounds
    out = replay_scuba_payload("google_breach_events", saved)["breachEvents"]
    assert "window_start" not in out and out["error_class"]
    assert replay_scuba_payload("google_breach_events", _sample([])["google_breach_events"])["breachEvents"]["window_start"]


def _dwd(tmp_path, **section):
    bounds = {key: section.pop(key) for key in ("window_start", "window_end") if key in section}
    sample = _sample([_authorise("111", [MAIL])], start=bounds.get("window_start", "2026-06-01T00:00:00Z"),
                     end=bounds.get("window_end", "2026-11-29T12:00:00Z"))
    sample["google_breach_events"]["breachEvents"].update(section)
    run_dir, rows = _findings(tmp_path, sample)
    state = json.loads((run_dir / "normalized/google_breach_events.json").read_text())["records"][-1]
    return rows[0]["returned_value"], rows[0]["description"], state


def test_a_dwd_finding_claims_the_grant_is_active_only_when_removals_were_read_through_now(tmp_path) -> None:
    value, text, state = _dwd(tmp_path / "ok")
    assert value["current_grant_status"] == "active" and "coverage_reason" not in value
    # The claim is made as of the end of the read, never as of the evaluation time.
    assert value["current_grant_status_as_of"] == "2026-11-29T12:00:00Z"
    assert "had not been removed as of 2026-11-29T12:00:00Z" in text
    assert state["removal_stream_complete"] is True
    # a read that ended before the evaluation (the removal could have come after it)
    value, text, _ = _dwd(tmp_path / "stale", window_end="2026-11-20T12:00:00Z")
    assert value["current_grant_status"] == "not_assessed" and value["coverage_reason"] == "read_ended_before_evaluation"
    assert "had not been removed" not in text and "current_grant_status_as_of" not in value
    # an unreadable or cut stream in the saved read
    value, _, state = _dwd(tmp_path / "cut", error_class="malformed_response", error="x")
    assert value["current_grant_status"] == "not_assessed" and value["coverage_reason"] == "removal_stream_incomplete"
    assert state["complete"] is False


def test_a_failed_removal_stream_stops_the_active_claim_but_another_failed_stream_does_not() -> None:
    from auditex.google_workspace.normalize import _scuba_read_records

    payloads = {"google_breach_events": _sample([_authorise("1", [MAIL])])["google_breach_events"]}
    done = [{"name": "google_breach_events", "status": "ok"}]
    rows = lambda name, status: [{"collector": "google_breach_events", "name": name, "status": status}]  # noqa: E731
    both = [*rows("AUTHORIZE_API_CLIENT_ACCESS", "ok"), *rows("REMOVE_API_CLIENT_ACCESS", "partial")]
    state = _scuba_read_records("google_breach_events", payloads, done, both)[-1]
    assert state["complete"] is False and state["removal_stream_complete"] is False
    other = [*rows("ASSIGN_ROLE", "partial"), *rows("REMOVE_API_CLIENT_ACCESS", "ok")]
    state = _scuba_read_records("google_breach_events", payloads, done, other)[-1]
    assert state["complete"] is False and state["removal_stream_complete"] is True


def test_the_read_state_names_the_streams_that_failed() -> None:
    from auditex.google_workspace.normalize import _scuba_read_records

    def state(*failed: str) -> dict:
        payload = _sample([], **dict.fromkeys(failed, "failed"))["google_breach_events"]
        payload["breachEvents"].update(error_class="rate_limited", error="x")
        done = [{"name": "google_breach_events", "status": "partial"}]
        return _scuba_read_records("google_breach_events", {"google_breach_events": payload}, done, [])[-1]

    assert state("ASSIGN_ROLE")["failed_events"] == ["ASSIGN_ROLE"] and "incomplete_reason" not in state("ASSIGN_ROLE")
    assert state(*sorted(BREACH_ADMIN_EVENTS))["incomplete_reason"] == "activity_read_failed"


def test_removal_coverage_needs_the_removal_streams_own_complete_row_for_the_bounds() -> None:
    from auditex.google_workspace.normalize import _scuba_read_records

    done = [{"name": "google_breach_events", "status": "ok"}]
    payloads = {"google_breach_events": _sample([_authorise("1", [MAIL])])["google_breach_events"]}
    row = lambda name: {"collector": "google_breach_events", "name": name, "status": "ok"}  # noqa: E731
    # Another stream has a live coverage row, the removal stream has none: never complete.
    state = _scuba_read_records("google_breach_events", payloads, done, [row("AUTHORIZE_API_CLIENT_ACCESS")])[-1]
    assert state["removal_stream_complete"] is False and state["complete"] is False
    every = [row(name) for name in BREACH_ADMIN_EVENTS]
    assert _scuba_read_records("google_breach_events", payloads, done, every)[-1]["removal_stream_complete"] is True
    # A saved read with no per-stream outcomes, or a removal outcome over other bounds, is not a complete removal read.
    bare = _sample([_authorise("1", [MAIL])])["google_breach_events"]
    del bare["breachEvents"]["streams"]
    state = _scuba_read_records("google_breach_events", {"google_breach_events": bare}, done, [])[-1]
    assert state["removal_stream_complete"] is False and state["complete"] is False
    moved = _sample([_authorise("1", [MAIL])])["google_breach_events"]
    remove = next(s for s in moved["breachEvents"]["streams"] if s["event"] == "REMOVE_API_CLIENT_ACCESS")
    remove["window_start"] = "2026-11-01T00:00:00Z"
    state = _scuba_read_records("google_breach_events", {"google_breach_events": moved}, done, [])[-1]
    assert state["removal_stream_complete"] is False
    # The live collector records each stream's outcome over the shared bounds.
    client = GoogleWorkspaceClient(object(), customer_id="C0123abc")
    client._services["admin", "reports_v1"] = SimpleNamespace(activities=lambda: _Service({}))
    section = GoogleBreachEventsCollector().run({"client": client}).payload["breachEvents"]
    assert [s["event"] for s in section["streams"]] == list(BREACH_ADMIN_EVENTS)
    assert all(s["status"] == "ok" and s["window_end"] == section["window_end"] for s in section["streams"])


@pytest.mark.parametrize(
    ("start", "end", "reason"),
    [
        ("2026-11-22T12:00:00Z", "2026-11-29T12:00:00Z", "audit_span_short:7"),  # short
        ("2026-05-23T12:00:00Z", "2026-11-19T12:00:00Z", "audit_span_short:20"),  # stale: ended ten days early
        ("2025-10-01T00:00:00Z", "2026-11-29T12:00:00Z", "retention_limited:184"),  # older than Reports keeps
        # Replays are compared exactly: 59 minutes short at the end, or 59 minutes past retention, is not clear.
        ("2026-06-01T00:00:00Z", "2026-11-29T11:01:00Z", "audit_span_short:29"),
        ("2026-05-29T11:01:00Z", "2026-11-29T12:00:00Z", "retention_limited:184"),
    ],
)
def test_saved_bounds_that_are_short_stale_or_beyond_retention_read_partial(tmp_path, start, end, reason) -> None:
    run_dir, _ = _findings(tmp_path, _sample([], start=start, end=end))
    row = _sweep_row(run_dir)
    assert (row["status"], row["reason"]) == ("partial", reason)


def test_fresh_saved_bounds_read_clear(tmp_path) -> None:
    run_dir, _ = _findings(tmp_path, _sample([]))
    assert _sweep_row(run_dir)["status"] == "clear"


def _sweep_row(run_dir, signal="gws.dwd_client"):
    sweep = json.loads((run_dir / "reports" / "report-pack.json").read_text())["breach_sweep"]
    return next(r for r in sweep["signals"] if r["id"] == signal)


def test_a_replay_starting_59_minutes_into_the_window_is_short(tmp_path) -> None:
    run_dir, _ = _findings(tmp_path, _sample([], start="2026-06-02T12:59:00Z"), window=180)
    assert (_sweep_row(run_dir)["status"], _sweep_row(run_dir)["reason"]) == ("partial", "audit_span_short:179")
    run_dir, _ = _findings(tmp_path / "whole", _sample([], start="2026-06-02T12:00:00Z"), window=180)
    assert _sweep_row(run_dir)["status"] == "clear"


def _streams_with(change):
    streams = _streams()
    change(streams)
    return streams


@pytest.mark.parametrize(
    "streams",
    [
        # a later ok entry for the removal stream after its partial one
        _streams(REMOVE_API_CLIENT_ACCESS="partial") + [_streams()[1]],
        # the removal stream twice, another stream missing
        _streams_with(lambda s: s.__setitem__(3, dict(s[1]))),
        _streams_with(lambda s: s[1].update(collection_truncated="true")),
        _streams_with(lambda s: s[1].update(collection_truncated=0)),
        _streams_with(lambda s: s[1].update(status=["ok"])),
        _streams_with(lambda s: s[1].update(status={"ok": True})),
        _streams_with(lambda s: s[1].update(status="OK")),
        _streams_with(lambda s: s[1].update(extra=1)),
        _streams_with(lambda s: s[1].pop("window_end")),
        _streams_with(lambda s: s.__setitem__(0, "AUTHORIZE_API_CLIENT_ACCESS")),
        {"REMOVE_API_CLIENT_ACCESS": "ok"},
        None,
    ],
)
def test_streams_not_exactly_as_the_collector_writes_them_read_not_assessed_malformed(tmp_path, streams) -> None:
    assert breach_streams(streams) is None
    sample = _sample([_authorise("111", [MAIL])])
    section = sample["google_breach_events"]["breachEvents"]
    if streams is None:
        del section["streams"]
    else:
        section["streams"] = streams
    assert "streams" not in replay_scuba_payload("google_breach_events", sample["google_breach_events"])["breachEvents"]
    run_dir, rows = _findings(tmp_path, sample)
    state = json.loads((run_dir / "normalized/google_breach_events.json").read_text())["records"][-1]
    assert (state["complete"], state["removal_stream_complete"], state["incomplete_reason"]) == (False, False, "malformed_section")
    # The authorise row is still evidence, so the signal is found with the gap listed; nothing else is judged.
    assert _sweep_row(run_dir)["status"] == "found" and "malformed_section" in _sweep_row(run_dir)["limits"]
    assert (_sweep_row(run_dir, "gws.super_admin")["status"], _sweep_row(run_dir, "gws.super_admin")["reason"]) == (
        "not_assessed", "malformed_section")
    # The grant is still evidence; whether it is active is not claimed.
    assert rows[0]["returned_value"]["current_grant_status"] == "not_assessed"


def test_well_formed_streams_round_trip() -> None:
    assert breach_streams(_streams()) == _streams()


def test_the_latest_grant_in_force_at_as_of_decides_with_its_own_scopes(tmp_path) -> None:
    events = [
        _authorise("111", [MAIL], time="2026-11-10T10:00:00Z"), _remove("111", "2026-11-11T10:00:00Z"),
        _authorise("111", [CALENDAR], time="2026-11-20T10:00:00Z"),  # narrow reauthorisation after a broad removal
        _authorise("222", [MAIL], time="2026-11-10T10:00:00Z"),
        _authorise("222", [CALENDAR], time="2026-11-21T10:00:00Z"),  # narrow grant replacing a broad one
    ]
    _, rows = _findings(tmp_path, _sample(events))
    by_id = {row["id"].rsplit(":", 1)[1]: row for row in rows}
    for client in ("111", "222"):
        value = by_id[client]["returned_value"]
        assert by_id[client]["severity"] == "medium" and value["scopes"] == [CALENDAR]
        assert value["authorised_at"].startswith("2026-11-2")


def test_events_after_as_of_are_ignored_so_a_replay_is_stable(tmp_path) -> None:
    end = "2026-11-29T18:00:00Z"  # the saved read ran past the as-of (12:00)
    base = [_authorise("111", [MAIL]), _authorise("333", [MAIL])]
    later = [_remove("111", "2026-11-29T13:00:00Z"), _authorise("222", [MAIL], time="2026-11-29T14:00:00Z"),
             _authorise("333", [CALENDAR], time="2026-11-29T15:00:00Z")]
    _, plain = _findings(tmp_path / "a", _sample(base, end=end))
    _, rows = _findings(tmp_path / "b", _sample(base + later, end=end))
    assert [(r["id"], r["severity"], r["returned_value"]) for r in rows] == [
        (r["id"], r["severity"], r["returned_value"]) for r in plain]
    assert sorted(r["returned_value"]["client_id"] for r in rows) == ["111", "333"]
    value = rows[0]["returned_value"]
    assert value["current_grant_status"] == "active" and value["current_grant_status_as_of"] == "2026-11-29T12:00:00Z"
