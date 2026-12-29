"""R019: a failed or skipped capability-gated read keeps its error in the payload section, so it is never 'collected'."""
from __future__ import annotations

import pytest

from azure_tenant_audit.collectors._capability_gated import (
    run_capability_gated_endpoints,
)
from azure_tenant_audit.collectors.defender import DefenderCollector
from azure_tenant_audit.collectors.sentinel_xdr import SentinelXdrCollector
from azure_tenant_audit.data_minimisation import minimise_user_text
from azure_tenant_audit.detection_coverage import build_detection_signals, section_state
from azure_tenant_audit.graph import GraphError

LICENCES = {"licensing": {"subscribedSkus": {"value": [
    {"capabilityStatus": "Enabled", "servicePlans": [{"servicePlanName": "WINDEFATP", "provisioningStatus": "Success"}]},
]}}}


class _Refusing:
    def get_all(self, path, params=None):
        raise GraphError("Missing role permissions on the request.", status=403, request=path)


def _alert_signal(payload: dict) -> dict:
    rows = build_detection_signals({"sentinel_xdr": payload, **LICENCES})
    return next(row for row in rows if row["name"] == "defender_alert_api")


def test_refused_alerts_read_is_not_collected_and_not_on() -> None:
    result = SentinelXdrCollector().run({"client": _Refusing()})
    assert _alert_signal(result.payload)["status"] != "on"
    section = result.payload["xdrAlerts"]
    assert section["value"] == [] and section["error_class"] == "insufficient_permissions" and section["error"]
    assert section_state({"sentinel_xdr": result.payload}, [], "sentinel_xdr", "xdrAlerts")[0] == "blocked"


def test_skipped_gated_read_carries_its_skip() -> None:
    result = SentinelXdrCollector().run({})
    section = result.payload["xdrAlerts"]
    assert section["status"] == "skipped" and section["error_class"] == "service_not_available" and section["error"]
    assert section_state({"sentinel_xdr": result.payload}, [], "sentinel_xdr", "xdrAlerts")[0] != "collected"


class _PagedSecurity:
    """300 incidents and alerts in pages of 100; ``fails_after`` refuses the page after that many rows."""

    def __init__(self, fails_after: int | None = None) -> None:
        self.fails_after = fails_after
        self.params: list[dict] = []
        self.pages = 0

    def iter_pages(self, path, params=None):
        self.params.append(dict(params or {}))
        for start in range(0, 300, 100):
            if start == self.fails_after:
                raise GraphError("Bad gateway", status=502, request=path)
            self.pages += 1
            yield {
                "value": [
                    {"id": str(index), "title": "Alert", "serviceSource": "microsoftDefenderForOffice365", "evidence": [
                        {"@odata.type": "#microsoft.graph.security.analyzedMessageEvidence", "subject": "constructed subject"},
                        {"@odata.type": "#microsoft.graph.security.processEvidence", "processCommandLine": "constructed line"},
                    ]}
                    for index in range(start, start + 100)
                ],
                "@odata.nextLink": "https://graph.microsoft.com/v1.0/next" if start < 200 else None,
            }

    def iter_items(self, path, params=None, *, result_limit=None):
        for page in self.iter_pages(path, params):
            yield from page["value"]


def _collect(client, collector=None, **context):
    chunks: list[tuple[str, list]] = []
    result = (collector or SentinelXdrCollector()).run({
        "client": client, "chunk_writer": lambda _c, name, page, rows, _m: chunks.append((name, rows)) or f"{name}-{page}", **context,
    })
    return result, chunks


def test_the_row_limit_and_the_window_bound_the_xdr_reads() -> None:
    client = _PagedSecurity()
    result, _chunks = _collect(client, top=50, since="2026-01-01T00:00:00Z", until="2026-01-08T00:00:00Z")

    assert client.pages == 2  # one page of each list
    assert {params["$filter"] for params in client.params} == {
        "createdDateTime ge 2026-01-01T00:00:00Z and createdDateTime le 2026-01-08T00:00:00Z"}
    assert result.status == "partial"
    assert {(row["item_count"], row["truncation_reason"]) for row in result.coverage} == {(50, "operator_limit")}
    assert SentinelXdrCollector.time_windowed is True


def test_a_failed_later_page_keeps_the_xdr_rows_already_read() -> None:
    result, chunks = _collect(_PagedSecurity(fails_after=200))

    failed = ("failed", 200, "pagination_failed")
    assert {row["name"]: (row["status"], row["item_count"], row["truncation_reason"]) for row in result.coverage} == {
        "xdrIncidents": failed, "xdrAlerts": failed}
    assert len(result.coverage) == 2 and result.payload.keys() == {"xdrIncidents", "xdrAlerts"}
    for name, section in result.payload.items():
        rows = [row for chunk, page in chunks if chunk == name for row in page]
        assert [row["id"] for row in rows] == [str(index) for index in range(200)]
        # The section itself holds the first rows only; the chunks hold all of them.
        assert section["item_count"] == 200 and section["value"] == rows[:20]
        assert (section["error_class"], bool(section["error"])) == (next(row["error_class"] for row in result.coverage), True)
    alerts = [row for chunk, page in chunks if chunk == "xdrAlerts" for row in page]
    assert {frozenset(row) for row in alerts} == {frozenset({"id", "title", "serviceSource"})}


@pytest.mark.parametrize(("collector", "section"), [(DefenderCollector(), "securityAlerts"), (SentinelXdrCollector(), "xdrAlerts")])
def test_alert_evidence_is_dropped_before_anything_is_written(collector, section: str) -> None:
    result, chunks = _collect(_PagedSecurity(), collector)
    rows = [row for name, page in chunks if name == section for row in page]
    replayed = minimise_user_text({section: {"value": next(_PagedSecurity().iter_pages("/x"))["value"]}})[section]["value"]
    chunk = minimise_user_text(next(_PagedSecurity().iter_pages("/x"))["value"])

    assert len(rows) == 300
    for written in (rows, result.payload[section]["value"], replayed, chunk):
        assert written[0] == {"id": "0", "title": "Alert", "serviceSource": "microsoftDefenderForOffice365"}
        assert "constructed" not in str(written)


@pytest.mark.parametrize("body", [{}, {"value": None}, {"value": {"id": "x"}}, []])
def test_a_gated_list_reply_without_its_list_is_a_failed_read(body) -> None:
    class _Client:
        def get_json(self, _path):
            return body

    payload, (row,) = run_capability_gated_endpoints("defender_cloud_apps", _Client(), [("appConsentRequests", "/requests")])
    assert (row["status"], row["error_class"], row["item_count"]) == ("failed", "incomplete_evidence", 0)
    assert payload["appConsentRequests"]["value"] == [] and payload["appConsentRequests"]["error"]


def test_an_alert_reply_without_its_list_does_not_turn_the_signal_on() -> None:
    class _Client(_PagedSecurity):
        def iter_pages(self, path, params=None):
            yield {}

    result, _chunks = _collect(_Client())
    assert _alert_signal(result.payload)["status"] != "on"


def test_a_failed_later_page_keeps_the_gated_rows_already_read() -> None:
    class _Client:
        def get_json(self, _path):
            return {"value": [{"id": "1"}], "@odata.nextLink": "https://graph.microsoft.com/v1.0/next"}

        def iter_items(self, path):
            yield {"id": "2"}
            raise GraphError("Bad gateway", status=502, request=path)

    payload, (row,) = run_capability_gated_endpoints("defender_cloud_apps", _Client(), [("appConsentRequests", "/requests")])
    assert [item["id"] for item in payload["appConsentRequests"]["value"]] == ["1", "2"]
    assert (row["status"], row["truncation_reason"]) == ("failed", "pagination_failed")
