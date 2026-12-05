"""The bounded OAuth token authorisation read and distinct-user breach rule."""
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest
from test_google_breach_events import _findings, _Service

from auditex.google_workspace.breach_rules import (
    token_authorize_coverage,
    token_authorize_spread,
)
from auditex.google_workspace.client import GoogleWorkspaceClient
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
    (grant("42", client=None), {}, "token_authorise_read_incomplete"),
    (grant("42", client=""), {}, "token_authorise_read_incomplete"),
    (grant("42", scopes=None), {}, "token_authorise_read_incomplete"),
    (grant("42", scopes=""), {}, "token_authorise_read_incomplete"),
    (grant("42", when="bad"), {}, "token_authorise_read_incomplete"),
])
def test_incomplete_token_evidence_suppresses_even_apparent_hits(bad, fields, reason):
    events = [grant(str(user)) for user in range(10, 15)]
    if bad is not None:
        events.append(bad)
    snap = snapshot(section(events, **fields))
    assert token_authorize_spread(snap, now=AS_OF, window_days=30) == []
    assert token_authorize_coverage(snap, now=AS_OF, window_days=30) == ({RULE: reason}, {})


def test_live_client_requests_only_the_token_authorise_stream():
    when = datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    service = _Service({("authorize", None): {"items": [grant("42", when=when)]}})
    client = GoogleWorkspaceClient(object(), customer_id="C0123abc")
    client._services["admin", "reports_v1"] = SimpleNamespace(activities=lambda: service)

    result = GoogleTokenAuthorizeEventsCollector().run({"client": client})

    assert result.status == "ok"
    assert result.payload["tokenAuthorizeEvents"]["value"] == [
        {"event_time": when, "client_id": CLIENT, "user_id": "42", "scopes": ["https://mail.google.com/"]},
    ]
    [call] = service.calls
    assert call["applicationName"] == "token"
    assert call["eventName"] == "authorize"
    assert call["userKey"] == "all"
    assert call["fields"] == "kind,nextPageToken,items(id(time),events(name,parameters(name,value,multiValue)),actor(profileId))"
    assert call["startTime"] == result.payload["tokenAuthorizeEvents"]["window_start"]
    assert call["endTime"] == result.payload["tokenAuthorizeEvents"]["window_end"]


def test_token_vocabulary_is_pinned():
    assert token_authorize_vocabulary() == ("token", "authorize", frozenset({"client_id", "app_name", "scope"}))
