"""The bounded OAuth token authorisation read and distinct-user breach rule."""
import json
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest
from test_google_breach_events import _findings, _Service

from auditex.google_workspace import run as google_run
from auditex.google_workspace.breach_rules import (
    token_authorize_coverage,
    token_authorize_spread,
)
from auditex.google_workspace.client import CollectedRows, GoogleWorkspaceClient
from auditex.google_workspace.collectors import (
    GoogleTokenAuthorizeEventsCollector,
    replay_scuba_payload,
    token_authorize_vocabulary,
)
from auditex.google_workspace.normalize import _scuba_read_records
from azure_tenant_audit.waivers import apply_waivers

CLIENT = "123456789-test.apps.googleusercontent.com"
CALENDAR = "https://www.googleapis.com/auth/calendar.readonly"
MAIL = "https://mail.google.com/"
AS_OF = datetime(2026, 11, 29, 12, tzinfo=UTC)
COLLECTOR = "google_token_authorize_events"
RULE = "google.breach_token_authorize_spread"


@pytest.fixture
def frozen_clock(monkeypatch):
    class FrozenDateTime(datetime):
        @classmethod
        def now(cls, tz=None):
            return AS_OF

    monkeypatch.setattr("auditex.google_workspace.collectors.datetime", FrozenDateTime)
    monkeypatch.setattr(google_run, "datetime", FrozenDateTime)


def grant(user, *, client=CLIENT, scopes=MAIL, when="2026-11-22T00:00:00Z"):
    return {
        "id": {"time": when},
        "actor": {"profileId": user, "email": "private-actor@example.com"},
        "events": [{"name": "authorize", "parameters": [
            {"name": "client_id", "value": client},
            {"name": "scope", "value": scopes},
            {"name": "app_name", "value": "Private application name"},
        ]}],
    }


def section(events, **fields):
    return {"tokenAuthorizeEvents": {
        "value": events, "window_start": "2026-06-03T12:00:00Z", "window_end": "2026-11-29T12:00:00Z", **fields,
    }}


def snapshot(payload):
    saved = replay_scuba_payload(COLLECTOR, payload)
    rows = _scuba_read_records(COLLECTOR, {COLLECTOR: saved}, [{"name": COLLECTOR, "status": "ok"}], [])
    return {COLLECTOR: {"records": rows}}


def test_token_spread_uses_distinct_users_one_finding_per_client_and_client_id_waivers(tmp_path):
    events = [grant(str(user)) for user in range(10, 15)]
    events += [grant(str(user), client="222", scopes=CALENDAR) for user in range(10, 15)]
    events += [grant(str(user), client="77185425430.apps.googleusercontent.com") for user in range(10, 16)]
    events += [grant(str(user), client="333") for user in (10, 11, 12, 13, 13, 13)]
    events += [grant("14", client="333", when="2026-08-30T12:00:00Z")]
    run, rows = _findings(tmp_path, {COLLECTOR: section(events)})
    assert [(row["id"], row["severity"], row["returned_value"]["users"]) for row in rows] == [
        ("google.breach_token_authorize_spread:123456789-test.apps.googleusercontent.com", "high", 5),
        ("google.breach_token_authorize_spread:222", "medium", 5),
    ]
    assert rows[0]["affected_objects"] == [CLIENT]
    waived = apply_waivers(rows, [{"rule_id": RULE, "finding_id": "google.breach_token_authorize_spread:222"}])
    assert [row["status"] for row in waived] == ["open", "accepted_risk"]
    raw = (run / "raw/google_token_authorize_events.json").read_text()
    assert "Private application name" not in raw and "private-actor@example.com" not in raw
    assert snapshot(section(events))[COLLECTOR]["records"][-1]["complete"] is True


@pytest.mark.parametrize(("bad", "fields", "reason"), [
    (None, {"status": "partial"}, "token_authorise_read_incomplete"),
    (None, {"collection_truncated": True}, "token_authorise_read_incomplete"),
    (None, {"window_start": "2026-11-13T12:00:00Z"}, "token_authorise_window_short"),
    (None, {"window_end": "2026-11-28T12:00:00Z"}, "token_authorise_window_short"),
    (grant(None), {}, "token_authorise_read_incomplete"),
    (grant(42), {}, "token_authorise_read_incomplete"),
    (grant(" "), {}, "token_authorise_read_incomplete"),
    (grant("105250506097979753968"), {}, "token_authorise_read_incomplete"),
    ({**grant("42"), "actor": {}}, {}, "token_authorise_read_incomplete"),
    (grant("42", client="unexpected-client-id"), {}, "token_authorise_read_incomplete"),
    (grant("42", scopes="http://www.google.com/m8/feeds/"), {}, "token_authorise_read_incomplete"),
    (grant("42", client=None), {}, "token_authorise_read_incomplete"),
    (grant("42", client=""), {}, "token_authorise_read_incomplete"),
    (grant("42", scopes=None), {}, "token_authorise_read_incomplete"),
    (grant("42", scopes=""), {}, "token_authorise_read_incomplete"),
    (grant("42", when="bad"), {}, "token_authorise_read_incomplete"),
])
def test_incomplete_token_evidence_keeps_a_proven_hit_and_reads_partial(bad, fields, reason):
    events = [grant(str(user)) for user in range(10, 15)]
    events += [grant(str(user), client="222") for user in range(10, 14)]
    if bad is not None:
        events.append(bad)
    snap = snapshot(section(events, **fields))
    findings = token_authorize_spread(snap, now=AS_OF, window_days=30)
    assert [(row["id"], row["returned_value"]["users"]) for row in findings] == [
        ("google.breach_token_authorize_spread:123456789-test.apps.googleusercontent.com", 5),
    ]
    assert token_authorize_coverage(snap, now=AS_OF, window_days=30) == ({}, {RULE: reason})


def test_a_window_longer_than_the_log_keeps_the_client_that_many_users_authorised():
    snap = snapshot(section([grant(str(user)) for user in range(10, 15)]))
    [finding] = token_authorize_spread(snap, now=AS_OF, window_days=365)
    assert finding["affected_objects"] == [CLIENT] and "lower bound" in finding["description"]
    assert token_authorize_coverage(snap, now=AS_OF, window_days=365) == ({}, {RULE: "token_authorise_window_short"})


def test_cut_token_read_below_threshold_is_partial():
    snap = snapshot(section([grant(str(user)) for user in range(10, 14)], collection_truncated=True))
    assert token_authorize_spread(snap, now=AS_OF, window_days=30) == []
    assert token_authorize_coverage(snap, now=AS_OF, window_days=30) == ({}, {RULE: "token_authorise_read_incomplete"})


def test_a_token_read_that_returned_nothing_usable_is_not_assessed():
    for fields in ({"error_class": "rate_limited", "error": "x"}, {"collection_truncated": True}):
        snap = snapshot(section([], **fields))
        assert token_authorize_coverage(snap, now=AS_OF, window_days=30) == ({RULE: "activity_read_failed"}, {})


def test_cut_token_read_in_a_shorter_window_preserves_a_proven_hit():
    events = [grant(str(user)) for user in range(10, 15)]
    snap = snapshot(section(events, collection_truncated=True, window_start="2026-11-13T12:00:00Z"))
    findings = token_authorize_spread(snap, now=AS_OF, window_days=30)
    assert [(row["id"], row["returned_value"]["users"]) for row in findings] == [
        ("google.breach_token_authorize_spread:123456789-test.apps.googleusercontent.com", 5),
    ]
    assert token_authorize_coverage(snap, now=AS_OF, window_days=30) == ({}, {RULE: "token_authorise_read_incomplete"})


def test_token_activity_keeps_a_valid_grant_beside_an_unreadable_event():
    events = [grant(str(user)) for user in range(10, 15)]
    events[-1]["events"] += grant("14", client="unexpected-client-id")["events"]
    snap = snapshot(section(events))
    findings = token_authorize_spread(snap, now=AS_OF, window_days=30)
    assert [(row["id"], row["returned_value"]["users"]) for row in findings] == [
        ("google.breach_token_authorize_spread:123456789-test.apps.googleusercontent.com", 5),
    ]
    assert token_authorize_coverage(snap, now=AS_OF, window_days=30) == ({}, {RULE: "token_authorise_read_incomplete"})


@pytest.mark.parametrize(("parameters", "start"), [
    ({}, "2026-10-30T11:00:00Z"),
    ({"breach_window_days": 9}, "2026-11-20T11:00:00Z"),
    ({"breach_window_days": 3650}, "2026-06-02T12:00:00Z"),
])
def test_live_client_requests_only_the_token_authorise_stream(parameters, start, frozen_clock):
    when = "2026-11-22T00:00:00Z"
    service = _Service({("authorize", None): {"items": [grant("42", when=when)]}})
    client = GoogleWorkspaceClient(object(), customer_id="C0123abc")
    client._services["admin", "reports_v1"] = SimpleNamespace(activities=lambda: service)

    result = GoogleTokenAuthorizeEventsCollector().run({"client": client, "rule_parameters": parameters})

    assert result.status == "ok"
    assert result.payload["tokenAuthorizeEvents"]["value"] == [
        {"event_time": when, "client_id": CLIENT, "user_id": "42", "scopes": ["https://mail.google.com/"]},
    ]
    [call] = service.calls
    assert call["applicationName"] == "token"
    assert call["eventName"] == "authorize"
    assert call["userKey"] == "all"
    assert call["fields"] == "kind,nextPageToken,items(id(time),events(name,parameters(name,value,multiValue)),actor(profileId))"
    assert call["startTime"] == result.payload["tokenAuthorizeEvents"]["window_start"] == start
    assert call["endTime"] == result.payload["tokenAuthorizeEvents"]["window_end"] == "2026-11-29T12:00:00Z"


def test_google_live_uses_the_manifest_token_window_and_reports_a_cut_read(tmp_path, monkeypatch, frozen_clock):
    def list_token_authorize_events(*, start_time, end_time):
        assert start_time == "2026-11-20T11:00:00Z"
        assert end_time == "2026-11-29T12:00:00Z"
        grants = [grant(str(user)) for user in range(10, 15)]
        return CollectedRows([*grants, grant("105250506097979753968")], truncated=True, result_limit=20_000)

    client = SimpleNamespace(list_token_authorize_events=list_token_authorize_events)
    monkeypatch.setattr(google_run, "google_dependency_status", lambda: {"available": True})
    monkeypatch.setattr(google_run, "build_google_credentials", lambda _config: object())
    monkeypatch.setattr(google_run, "GoogleWorkspaceClient", lambda *_args, **_kwargs: client)
    config = google_run.GoogleRunConfig(
        tenant_name="Example", run_name="cut", out=tmp_path, domain="example.com", collectors=COLLECTOR,
        subject="admin@example.com", breach_window_days=9,
    )

    assert google_run.run_google_live(config) == 1
    run = tmp_path / "Example-cut"
    manifest = json.loads((run / "run-manifest.json").read_text())
    assert manifest["rule_parameters"]["breach_window_days"] == 9
    raw = (run / "raw/google_token_authorize_events.json").read_text()
    evidence = json.loads(raw)["tokenAuthorizeEvents"]
    assert evidence["window_start"] == "2026-11-20T11:00:00Z"
    assert evidence["collection_truncated"] is True
    assert len(evidence["value"]) == 5
    assert "105250506097979753968" not in raw
    findings = json.loads((run / "findings/findings.json").read_text())
    [finding] = [row for row in findings if row["rule_id"] == RULE]
    assert finding["id"] == "google.breach_token_authorize_spread:123456789-test.apps.googleusercontent.com"
    assert finding["returned_value"]["users"] == 5
    assert "lower bound" in finding["description"]


def test_token_vocabulary_is_pinned():
    assert token_authorize_vocabulary() == ("token", "authorize", frozenset({"client_id", "app_name", "scope"}))
