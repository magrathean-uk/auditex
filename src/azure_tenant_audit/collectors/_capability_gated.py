"""Shared helpers for capability-gated collectors.

A capability-gated collector uses Microsoft Graph (or another auth context)
to probe optional services such as Sentinel XDR, Defender for Cloud Apps, or
Copilot governance. When the tenant lacks the underlying license or the
service is not provisioned, the collector translates the upstream error into
a structured diagnostic instead of crashing the run.
"""
from __future__ import annotations

import csv
import time
from collections.abc import Callable, Collection, Iterable
from io import StringIO
from typing import Any

from ..collection_gaps import (
    REASON_NEXT_LINK_REFUSED,
    REASON_PAGINATION_FAILED,
    REASON_PAGINATION_NOT_FOLLOWED,
)
from ..graph import INCOMPLETE_EVIDENCE, GraphError
from .base import Collector, CollectorResult, _classify_graph_error, record_truncation


def _coverage_row(
    collector: str,
    name: str,
    endpoint: str,
    status: str,
    item_count: int,
    duration_ms: float,
    *,
    error_class: str | None = None,
    error: str | None = None,
) -> dict[str, Any]:
    return {
        "collector": collector,
        "type": "graph",
        "name": name,
        "endpoint": endpoint,
        "status": status,
        "item_count": item_count,
        "duration_ms": duration_ms,
        "error_class": error_class,
        "error": error,
    }


def _parse_csv(content: str) -> list[dict[str, str]]:
    if not content or not content.strip():
        return []
    return [dict(row) for row in csv.DictReader(StringIO(content.lstrip("\ufeff")))]


def run_capability_gated_endpoints(
    collector_name: str,
    client: Any,
    endpoints: Iterable[tuple[str, str]],
    *,
    log_event: Callable[[str, str, dict[str, Any] | None], None] | None = None,
    skip_reason: str = "no Graph client available; service likely unlicensed in this tenant",
    csv_rows: dict[str, Callable[[list[dict[str, str]]], list[dict[str, Any]]]] | None = None,
    objects: Collection[str] = (),
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Run each endpoint once; ``csv_rows`` maps endpoint names that return CSV reports to a row mapper.

    ``objects`` names the endpoints that answer one object. Every other endpoint answers a list, and a reply without
    its list is a failed read, never one collected row.
    """
    payload: dict[str, Any] = {}
    coverage: list[dict[str, Any]] = []

    if client is None or not hasattr(client, "get_json"):
        for name, endpoint in endpoints:
            # The section names its skip, so a reader of the payload never mistakes it for an empty read (R019).
            payload[name] = {"value": [], "status": "skipped", "error_class": "service_not_available", "error": skip_reason}
            coverage.append(
                _coverage_row(
                    collector_name,
                    name,
                    endpoint,
                    "skipped",
                    0,
                    0.0,
                    error_class="service_not_available",
                    error=skip_reason,
                )
            )
        return payload, coverage

    for name, endpoint in endpoints:
        start = time.perf_counter()
        rows: list[dict[str, Any]] = []
        status = "ok"
        error_class: str | None = None
        error: str | None = None
        cut: str | None = None
        try:
            if csv_rows and name in csv_rows:
                rows = csv_rows[name](_parse_csv(client.get_content(endpoint)))
            elif name in objects:
                response = client.get_json(endpoint)
                if not isinstance(response, dict) or not response:
                    raise GraphError(f"No object in the reply from {endpoint}", request=endpoint, error_code=INCOMPLETE_EVIDENCE)
                rows = [response["value"] if isinstance(response.get("value"), dict) else response]
            else:
                response = client.get_json(endpoint)
                values = response.get("value") if isinstance(response, dict) else None
                if not isinstance(values, list):
                    raise GraphError(f"Non-list response from {endpoint}", request=endpoint, error_code=INCOMPLETE_EVIDENCE)
                rows = [item for item in values if isinstance(item, dict)]
                if next_link := response.get("@odata.nextLink"):
                    if hasattr(client, "iter_items"):
                        # The shared paging path follows the rest of the list (and refuses a link off Graph). Rows are
                        # taken one by one, so those read before a failed later page are kept.
                        for item in client.iter_items(next_link):
                            rows.append(item)
                    else:
                        # Without paging the rows after this page were not read: a gap, never a clean read.
                        cut = REASON_PAGINATION_NOT_FOLLOWED
        except Exception as exc:  # noqa: BLE001
            status = "failed"
            error_class, error = _classify_graph_error(exc)
            if error_class == "incomplete_evidence":
                rows = []  # a malformed page or a paging loop: what came before it is withheld, as in the shared runner
            elif rows:
                cut = REASON_NEXT_LINK_REFUSED if error_class == "next_link_refused" else REASON_PAGINATION_FAILED
        duration_ms = round((time.perf_counter() - start) * 1000, 2)
        payload[name] = {"value": rows}
        if status == "failed":
            # A failed read keeps its error in the section, as other collectors do (R019): an empty list with no
            # error reads as 'collected' to detection coverage and normalisation.
            payload[name].update({"error": error or "read failed", "error_class": error_class})
        row = _coverage_row(
            collector_name,
            name,
            endpoint,
            status,
            len(rows),
            duration_ms,
            error_class=error_class,
            error=error,
        )
        if cut:
            record_truncation(row, list_name=name, rows=len(rows), limit=None, reason=cut)
            payload[name].update({"collection_truncated": True, "truncation_reason": cut})
        coverage.append(row)
        if log_event:
            log_event(
                "collector.endpoint.finished",
                "Collector endpoint request completed",
                {
                    "collector": collector_name,
                    "endpoint_name": name,
                    "status": status,
                    "item_count": len(rows),
                    "duration_ms": duration_ms,
                    "error_class": error_class,
                },
            )
    return payload, coverage


def build_collector_result(
    collector: Collector,
    payload: dict[str, Any],
    coverage: list[dict[str, Any]],
    *,
    partial_message: str,
) -> CollectorResult:
    partial = any(row.get("status") not in {"ok"} for row in coverage)
    return CollectorResult(
        name=collector.name,
        status="partial" if partial else "ok",
        payload=payload,
        item_count=sum(int(row.get("item_count") or 0) for row in coverage),
        message=partial_message if partial else "",
        coverage=coverage,
    )
