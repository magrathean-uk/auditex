"""Regression tests for the collectors-transport review lane (Graph transport, retries and the permission stop)."""
from __future__ import annotations

import pytest
from support import fake_graph_client, graph_response

from azure_tenant_audit.collectors.base import _classify_graph_error
from azure_tenant_audit.graph import GraphError


def _licence_403(code: str = "AadPremiumLicenseRequired") -> object:
    return graph_response(
        403,
        {"error": {"code": code, "message": "The tenant needs to have Microsoft Entra ID P2 license."}},
    )


@pytest.mark.parametrize("mode", ["safe", "ultra-safe"])
def test_licence_403s_do_not_trip_the_permission_stop(monkeypatch, mode) -> None:
    """R004: a licence answer is not a permission refusal, so sibling reads of the family are still sent."""
    client = fake_graph_client(throttle_mode=mode)
    client.sleep = lambda _seconds: None
    sent: list[str] = []

    def _request(method, url, headers=None, timeout=None, **kwargs):  # noqa: ARG001
        sent.append(url)
        return _licence_403()

    monkeypatch.setattr(client.session, "request", _request)
    for path in (
        "/roleManagement/directory/roleAssignmentSchedules",
        "/roleManagement/directory/roleAssignmentScheduleInstances",
        "/roleManagement/directory/roleEligibilitySchedules",
    ):
        with pytest.raises(GraphError) as caught:
            client.get_json(path)
        assert caught.value.error_code != "PermissionStop"
        assert _classify_graph_error(caught.value)[0] == "license_required"
    assert len(sent) == 3


def test_genuine_permission_refusals_still_trip_the_stop(monkeypatch) -> None:
    client = fake_graph_client(throttle_mode="ultra-safe")
    monkeypatch.setattr(
        client.session,
        "request",
        lambda *a, **k: graph_response(
            403, {"error": {"code": "Authorization_RequestDenied", "message": "Insufficient privileges"}}
        ),
    )
    with pytest.raises(GraphError):
        client.get_json("/users")
    with pytest.raises(GraphError) as caught:
        client.get_json("/users")
    assert caught.value.error_code == "PermissionStop"


def test_transport_errors_are_retried_like_server_errors(monkeypatch) -> None:
    """R033: one read timeout or connection reset is retried within the throttle policy, not raised at once."""
    from requests.exceptions import ConnectionError as RequestsConnectionError
    from requests.exceptions import ReadTimeout

    client = fake_graph_client(throttle_mode="ultra-safe")
    waits: list[float] = []
    client.sleep = waits.append
    answers: list[object] = [ReadTimeout("read timed out"), RequestsConnectionError("reset"), graph_response(200, {"value": []})]

    def _request(method, url, headers=None, timeout=None, **kwargs):  # noqa: ARG001
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(client.session, "request", _request)
    assert client.get_json("/identity/conditionalAccess/policies") == {"value": []}
    assert answers == []
    assert len([w for w in waits if w >= 2.0]) == 2


def test_transport_errors_stop_after_the_server_error_bound(monkeypatch) -> None:
    from requests.exceptions import ReadTimeout

    client = fake_graph_client(throttle_mode="safe")
    client.sleep = lambda _seconds: None
    calls = {"count": 0}

    def _request(method, url, headers=None, timeout=None, **kwargs):  # noqa: ARG001
        calls["count"] += 1
        raise ReadTimeout("read timed out")

    monkeypatch.setattr(client.session, "request", _request)
    with pytest.raises(ReadTimeout):
        client.get_json("/users")
    # safe: server_error_retries=3, so four attempts in all.
    assert calls["count"] == 4


def test_a_huge_retry_after_on_an_ordinary_read_is_a_recorded_gap_not_an_hour_long_sleep(monkeypatch) -> None:
    """R104: outside $batch, a Retry-After past the policy's wait bound is not slept; the 429 is returned as a gap."""
    from azure_tenant_audit.graph import THROTTLE_POLICIES

    client = fake_graph_client(throttle_mode="safe")
    waits: list[float] = []
    client.sleep = waits.append
    monkeypatch.setattr(
        client.session,
        "request",
        lambda *a, **k: graph_response(
            429, {"error": {"code": "TooManyRequests", "message": "slow down"}}, headers={"Retry-After": "3600"}
        ),
    )
    with pytest.raises(GraphError) as caught:
        client.get_json("/users")
    assert caught.value.status == 429
    assert sum(waits) <= THROTTLE_POLICIES["safe"].max_retry_wait_seconds


def test_ordinary_read_retry_waits_share_one_bound(monkeypatch) -> None:
    """R104: repeated 429s on one read stop once their waits would pass max_retry_wait_seconds."""
    from azure_tenant_audit.graph import THROTTLE_POLICIES

    client = fake_graph_client(throttle_mode="safe")
    waits: list[float] = []
    client.sleep = waits.append
    monkeypatch.setattr(
        client.session,
        "request",
        lambda *a, **k: graph_response(429, {"error": {"code": "TooManyRequests"}}, headers={"Retry-After": "50"}),
    )
    with pytest.raises(GraphError):
        client.get_json("/users")
    retry_waits = [w for w in waits if w >= 50]
    assert retry_waits == [50.0, 50.0]
    assert sum(retry_waits) <= THROTTLE_POLICIES["safe"].max_retry_wait_seconds


class _Script:
    """Answers each request through ``answer(url, params)`` and records it with the bearer token it carried."""

    def __init__(self, answer) -> None:
        self.answer = answer
        self.sent: list[str] = []
        self.tokens: list[str] = []

    def request(self, method, url, headers=None, timeout=None, params=None, **kwargs):  # noqa: ARG002
        self.sent.append(url.removeprefix("https://graph.microsoft.com/v1.0"))
        self.tokens.append(headers["Authorization"])
        return self.answer(url, params or {})


def _scripted(answer, *, mode: str = "safe"):
    client = fake_graph_client(throttle_mode=mode)
    clock = {"now": 0.0}
    waits: list[float] = []

    def sleep(seconds: float) -> None:
        waits.append(seconds)
        clock["now"] += seconds

    client.sleep, client.clock = sleep, lambda: clock["now"]
    client.session = _Script(answer)
    return client, client.session, waits, clock


def _throttled(retry_after: str, status: int = 429):
    return graph_response(status, {"error": {"code": "TooManyRequests", "message": "slow down"}}, headers={"Retry-After": retry_after})


def test_a_read_after_a_long_retry_after_is_not_sent_until_the_window_passed() -> None:
    client, session, _, clock = _scripted(lambda url, params: _throttled("600") if len(session.sent) == 1 else graph_response(200, {"value": []}))
    with pytest.raises(GraphError):
        client.get_json("/users")
    with pytest.raises(GraphError) as held:
        client.get_json("/users/u1/memberOf")
    assert held.value.status == 429 and held.value.error_code == "ThrottleHold"
    assert _classify_graph_error(held.value)[0] == "graph_http_429"
    client.get_json("/groups")
    assert session.sent == ["/users", "/groups"], "only the throttled service is held"
    clock["now"] += 600
    client.get_json("/users")
    assert session.sent[-1] == "/users"


def test_the_rest_of_a_retry_after_that_fits_is_waited_out_before_the_next_read() -> None:
    client, session, waits, _ = _scripted(lambda url, params: _throttled("130") if len(session.sent) == 1 else graph_response(200, {"value": []}))
    with pytest.raises(GraphError):
        client.get_json("/users")
    client.sleep(30)
    client.get_json("/users")
    assert session.sent == ["/users", "/users"] and waits == [30, 100.0]


def test_waits_for_announced_windows_are_bounded_for_the_whole_run() -> None:
    client, _, waits, _ = _scripted(lambda url, params: _throttled("110"))
    for _ in range(50):
        with pytest.raises(GraphError):
            client.get_json("/users")
    assert sum(waits) <= 120 + 5 * 120 + 50


@pytest.mark.parametrize("status", [503, 504])
def test_a_server_error_waits_for_its_retry_after(status: int) -> None:
    client, _, waits, _ = _scripted(lambda url, params: _throttled("30", status) if not waits else graph_response(200, {"value": []}))
    assert client.get_json("/users") == {"value": []}
    assert waits == [30.0]


def test_a_refused_permission_stops_only_the_reads_that_need_it() -> None:
    denied = graph_response(403, {"error": {"code": "Authorization_RequestDenied", "message": "Insufficient privileges"}})

    def answer(url, params):
        refused = "signInActivity" in str(params.get("$select")) or url.endswith(("/issues", "/healthOverviews"))
        return denied if refused else graph_response(200, {"value": []})

    client, session, _, _ = _scripted(answer, mode="ultra-safe")
    for _ in range(2):
        with pytest.raises(GraphError):
            client.get_json("/users", params={"$select": "id,signInActivity"})
    assert len(session.sent) == 1, "the refused read itself is still stopped"
    client.get_json("/users", params={"$select": "id"})
    for path in ("healthOverviews", "issues"):
        with pytest.raises(GraphError):
            client.get_json(f"/admin/serviceAnnouncement/{path}")
    client.get_json("/admin/serviceAnnouncement/messages")
    assert session.sent[-1] == "/admin/serviceAnnouncement/messages"


def _certificate_client(answer, monkeypatch):
    client, session, _, _ = _scripted(answer)
    client.auth.certificate = object()
    minted: list[str] = []

    def exchange(scope):  # noqa: ARG001
        minted.append(f"token-{len(minted) + 1}")
        return minted[-1], 3600.0, None

    monkeypatch.setattr(client, "_certificate_exchange", exchange)
    return client, session, minted


def test_a_token_that_expired_while_the_computer_slept_is_minted_again(monkeypatch) -> None:
    import time

    client, _, minted = _certificate_client(lambda url, params: graph_response(200, {"value": []}), monkeypatch)
    client.get_json("/users")
    client.get_json("/users")
    assert len(minted) == 1
    woken = time.time() + 7200  # the monotonic clock did not move
    monkeypatch.setattr("azure_tenant_audit.graph.time.time", lambda: woken)
    client.get_json("/users")
    assert len(minted) == 2


def test_a_refused_token_is_replaced_once_and_the_read_sent_again(monkeypatch) -> None:
    refused = graph_response(401, {"error": {"code": "InvalidAuthenticationToken", "message": "the token is expired."}})
    client, session, minted = _certificate_client(
        lambda url, params: refused if session.tokens[-1] == "Bearer token-1" else graph_response(200, {"value": []}), monkeypatch)
    assert client.get_json("/users") == {"value": []}
    assert session.tokens == ["Bearer token-1", "Bearer token-2"]

    # A new token that is refused as well is not replaced again, by this read or a later one.
    client, session, minted = _certificate_client(lambda url, params: refused, monkeypatch)
    for path in ("/users", "/groups"):
        with pytest.raises(GraphError):
            client.get_json(path)
    assert len(minted) == 2 and len(session.sent) == 3


def test_an_intune_401_for_a_missing_scope_does_not_mint_a_new_token(monkeypatch) -> None:
    forbidden = graph_response(401, {"error": {"code": "Unauthorized", "message": '{"ErrorCode":"Forbidden"}'}})
    client, session, minted = _certificate_client(lambda url, params: forbidden, monkeypatch)
    with pytest.raises(GraphError):
        client.get_json("/deviceManagement/managedDevices")
    assert len(minted) == 1 and len(session.sent) == 1


def test_a_success_status_with_only_an_error_object_is_a_failed_read() -> None:
    client, _, _, _ = _scripted(lambda url, params: graph_response(200, {"error": {"code": "Oops", "message": "not now"}}))
    with pytest.raises(GraphError) as caught:
        client.get_json("/admin/sharepoint/settings")
    assert _classify_graph_error(caught.value)[0] == "incomplete_evidence"


@pytest.mark.parametrize("body", [{}, {"value": None}, {"error": {"code": "Oops"}}])
def test_a_risky_user_answer_without_its_list_is_not_zero_users_at_risk(body) -> None:
    from azure_tenant_audit.collectors.identity_protection import (
        IdentityProtectionCollector,
    )

    client, _, _, _ = _scripted(lambda url, params: graph_response(200, body))
    result = IdentityProtectionCollector().run({"client": client})
    assert result.status == "partial" and result.payload["riskyUserSummary"]["value"] == []
    assert result.coverage[0]["error_class"] == "incomplete_evidence"
