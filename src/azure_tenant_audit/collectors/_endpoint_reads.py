"""Per-object Graph reads shared by the collectors, and the fan-outs of the Intune collectors: policy assignments and
Defender state.

Two Intune reads need one request per object: the assignments of a policy and the ``windowsProtectionState`` of a
managed device. Both read the object ids from a list the collector already read (from its chunk files when
the list was streamed to disk), expand at most ``limit`` of them, and say plainly when they stopped short:

* the section carries ``collection_truncated`` and a ``fanout`` summary, so normalization treats the
  evidence as a limited read and never as a complete one, and lists the cut under ``collection_gaps``;
* the coverage rows (a ``<name>`` row for the reads and a derived ``<name>Fanout`` row for the cut) are marked
  ``section_scoped``: the gap belongs to this section alone. The collector's own status comes from its base
  reads (:func:`collector_partial`), so a cut Defender read or one failed assignment read does not make every
  rule of the collector ``not_assessed``. The rules that read the section report the gap themselves
  (``defender_state_truncated``, ``policy_assignments_not_read_for_every_policy``) and never pass on it. The run
  names the gap too (``collection_gaps.section_gap_records``): in the manifest's ``coverage_gaps``, the normalized
  ``collection_gaps``, the handoff limitations and a gate warning.

Every request is a GET; v1.0 reads go through ``$batch`` (GET-only inner requests) when the client has it.
Beta endpoints are read one at a time because ``$batch`` here targets v1.0.
"""
from __future__ import annotations

import time
from collections.abc import Callable, Mapping, Sequence
from contextlib import nullcontext
from dataclasses import dataclass
from typing import Any

from ..chunk_reader import iter_endpoint_records
from ..collection_gaps import (
    REASON_FANOUT_LIMIT,
    REASON_INPUT_LIMITED,
    REASON_PAGINATION_FAILED,
    SECTION_SCOPED,
    TRUNCATION_ERROR_CLASS,
    section_was_cut,
)
from ..distinct_records import canonical_text
from ..endpoint_posture import (
    PROTECTION_FIELDS,
    READ_FAILED,
    READ_NOT_REPORTED,
    READ_OK,
    project,
)
from ..graph import (
    BATCH_UNAVAILABLE,
    INCOMPLETE_EVIDENCE,
    GraphError,
    error_only_body,
    graph_url,
)
from .base import _classify_graph_error, record_truncation

# Policies and profiles are few; the windows devices of a small tenant fit in one go. Beyond these bounds the
# collector records a fan-out gap instead of reading on without limit.
ASSIGNMENT_FANOUT_LIMIT = 100
DEFENDER_FANOUT_LIMIT = 100

STATUS_OK = "ok"
STATUS_NOT_FOUND = "not_found"
STATUS_FAILED = "failed"


def mark_section_scoped(rows: Sequence[dict[str, Any]]) -> None:
    """Mark coverage rows whose gap is confined to their own section."""
    for row in rows:
        row[SECTION_SCOPED] = True


def collector_partial(coverage: Sequence[Mapping[str, Any]]) -> bool:
    """Whether a base read of the collector failed or was cut: section-scoped rows are left out."""
    return any(row.get("status") != "ok" for row in coverage if not row.get(SECTION_SCOPED))


def scoped_gap_message(label: str, coverage: Sequence[Mapping[str, Any]]) -> str:
    """The collector message when only section-scoped reads are incomplete (empty when none is)."""
    names = sorted({str(row.get("name")) for row in coverage if row.get(SECTION_SCOPED) and row.get("status") != "ok"})
    return f"{label} read in full; incomplete section-scoped reads (see coverage): {', '.join(names)}" if names else ""


@dataclass
class ObjectRead:
    """The outcome of one GET: ``status`` is ``ok``, ``not_found`` (HTTP 404) or ``failed``.

    ``later_page_failed`` marks a failed read whose ``rows`` are the ones read before a later page failed.
    """

    status: str
    body: Any = None
    rows: list[dict[str, Any]] | None = None
    error_class: str | None = None
    error: str | None = None
    error_code: str | None = None
    later_page_failed: bool = False


def _failure(status: Any, message: Any, error_code: Any, request: str) -> ObjectRead:
    return _failed_read(
        GraphError(
            str(message or "Graph request failed."),
            status=status if isinstance(status, int) else None,
            request=request,
            error_code=error_code if isinstance(error_code, str) else None,
        )
    )


def _failed_read(exc: Exception) -> ObjectRead:
    error_class, error = _classify_graph_error(exc)
    status = STATUS_NOT_FOUND if getattr(exc, "status", None) == 404 else STATUS_FAILED
    return ObjectRead(status, error_class=error_class, error=error, error_code=getattr(exc, "error_code", None))


def _unreadable(endpoint: str, *, rows: bool) -> ObjectRead:
    """A success status without the data that was asked for."""
    return _failure(200, f"The reply carried no {'list' if rows else 'object'}; evidence withheld.", INCOMPLETE_EVIDENCE, endpoint)


def _read_list(values: Any, endpoint: str, *, body: dict[str, Any] | None = None) -> ObjectRead:
    if not isinstance(values, list):
        return _unreadable(endpoint, rows=True)
    if any(not isinstance(row, dict) for row in values):
        return _failure(200, "The reply contained a list member that was not an object.", INCOMPLETE_EVIDENCE, endpoint)
    return ObjectRead(STATUS_OK, body=body, rows=list(values))


def _from_batch(result: Any, endpoint: str, *, rows: bool) -> ObjectRead:
    status = result.get("status") if isinstance(result, dict) else None
    body = result.get("body") if isinstance(result, dict) else None
    if status == 200 and isinstance(body, dict):
        if not rows and not error_only_body(body):
            return ObjectRead(STATUS_OK, body=body)
        if rows:
            # A missing or malformed list says nothing about the object: only a real empty list reads as empty.
            return _read_list(body.get("value"), endpoint, body=body)
        return _unreadable(endpoint, rows=False)
    error_code = result.get("error_code") if isinstance(result, dict) else None
    message = result.get("error") if isinstance(result, dict) else None
    if isinstance(body, dict):
        error = body.get("error")
        if isinstance(error, dict):
            error_code = error_code or error.get("code")
            message = message or error.get("message")
        elif isinstance(error, str):
            message = message or error
    if status == 200:
        return _unreadable(endpoint, rows=rows)
    return _failure(status, message, error_code, endpoint)


def _read_one(client: Any, endpoint: str, *, api_version: str, rows: bool, top: str | None = "50") -> ObjectRead:
    try:
        if rows:
            target = graph_url(endpoint, api_version) if api_version != "v1.0" else endpoint
            values = client.get_all(target, params={"$top": top} if top else {})
            return _read_list(values, endpoint)
        if api_version != "v1.0":
            return ObjectRead(STATUS_OK, body=client.get_json(graph_url(endpoint, api_version), full_url=True))
        return ObjectRead(STATUS_OK, body=client.get_json(endpoint))
    except Exception as exc:  # noqa: BLE001
        return _failed_read(exc)


def read_endpoints(
    client: Any,
    endpoints: Sequence[str],
    *,
    rows: bool,
    api_version: str = "v1.0",
    top: str | None = "50",
    batch_size: int | None = None,
) -> list[ObjectRead]:
    """GET every endpoint in order. ``rows`` reads a collection (following a next-page link); otherwise one object.

    ``top`` is the ``$top`` each collection read asks for; ``None`` sends none, for a collection that does not accept it.
    ``batch_size`` paces a large fan-out: at most that many endpoints go to one ``get_batch`` call (``None``: all of them).
    """
    if not endpoints:
        return []
    if not (api_version == "v1.0" and hasattr(client, "get_batch")):
        return [_read_one(client, endpoint, api_version=api_version, rows=rows, top=top) for endpoint in endpoints]
    size = batch_size if batch_size and batch_size > 0 else len(endpoints)
    results: list[ObjectRead] = []
    for offset in range(0, len(endpoints), size):
        results.extend(_read_batch(client, list(endpoints[offset : offset + size]), rows=rows, top=top))
    return results


def _read_batch(client: Any, endpoints: list[str], *, rows: bool, top: str | None) -> list[ObjectRead]:
    try:
        batch = client.get_batch([{"path": endpoint, "params": {"$top": top} if rows and top else {}} for endpoint in endpoints])
    except Exception:  # noqa: BLE001
        batch = None
    if not (isinstance(batch, list) and len(batch) == len(endpoints)):
        batch = [{"error_code": BATCH_UNAVAILABLE}] * len(endpoints)
    results: list[ObjectRead] = []
    # Items are read alone only when batching itself did not work. A throttled or failing service is not asked again.
    with client.shared_wait() if hasattr(client, "shared_wait") else nullcontext():
        for item, endpoint in zip(batch, endpoints, strict=True):
            if isinstance(item, dict) and item.get("error_code") == BATCH_UNAVAILABLE:
                results.append(_read_one(client, endpoint, api_version="v1.0", rows=rows, top=top))
                continue
            result = _from_batch(item, endpoint, rows=rows)
            if rows:
                _read_later_pages(client, result)
            results.append(result)
    return results


def _read_later_pages(client: Any, result: ObjectRead) -> None:
    """Add the rows behind the next-page link of a batched list. A failed page keeps the rows read so far and the error."""
    link = result.body.get("@odata.nextLink") if isinstance(result.body, dict) else None
    if result.status != STATUS_OK or result.rows is None or not isinstance(link, str) or not link:
        return
    try:
        for row in client.iter_items(link):
            if not isinstance(row, dict):
                raise GraphError("A later page contained a list member that was not an object.", error_code=INCOMPLETE_EVIDENCE)
            result.rows.append(row)
    except Exception as exc:  # noqa: BLE001
        result.status, result.later_page_failed = STATUS_FAILED, True
        result.error_class, result.error = _classify_graph_error(exc)


def list_coverage_row(
    collector: str, name: str, endpoint: str, result: ObjectRead, started: float, **object_ids: str
) -> dict[str, Any]:
    """The coverage row of one object's list read by :func:`read_endpoints`."""
    row: dict[str, Any] = {
        "collector": collector,
        "type": "graph",
        "name": name,
        "endpoint": endpoint,
        **object_ids,
        "status": "ok" if result.status == STATUS_OK else "failed",
        "item_count": len(result.rows or ()),
        "duration_ms": round((time.perf_counter() - started) * 1000, 2),
        "error_class": result.error_class,
        "error": result.error,
    }
    if result.later_page_failed:
        # The rows read so far stay, marked cut: the object's read is a failed, truncated gap.
        record_truncation(row, list_name=name, rows=row["item_count"], limit=None, reason=REASON_PAGINATION_FAILED)
    return row


EndpointInput = tuple[list[dict[str, Any]], list[dict[str, Any]], bool, bool]


def input_rows(source: Any, run_dir: Any) -> EndpointInput:
    """``(rows, issues, failed, cut)`` of a list the collector already read, chunk files included."""
    section = source if isinstance(source, Mapping) else {}
    issues: list[dict[str, Any]] = []
    rows = list(iter_endpoint_records(section, run_dir, issues=issues)) if section else []
    return rows, issues, (not section) or bool(section.get("error")), section_was_cut(section)


def _eligible_inputs(
    rows: list[dict[str, Any]], eligible: Callable[[dict[str, Any]], bool] | None,
) -> tuple[list[dict[str, Any]], int]:
    # The cap counts distinct eligible observations. Conflicting rows with one ID remain separate observations.
    held: dict[str, dict[str, Any] | set[str]] = {}
    selected = []
    input_count = 0
    for row in rows:
        identifier = row.get("id")
        if not isinstance(identifier, str) or not identifier or (eligible is not None and not eligible(row)):
            continue
        input_count += 1
        previous = held.get(identifier)
        if previous is None:
            held[identifier] = row
        else:
            # Only repeated IDs need serialization, so a large inventory of unique rows stays inexpensive.
            if isinstance(previous, dict):
                previous = {canonical_text(previous)}
                held[identifier] = previous
            content = canonical_text(row)
            if content in previous:
                continue
            previous.add(content)
        selected.append(row)
    return selected, input_count


def _fanout_summary(
    *, scope: str, limit: int, input_count: int, selected: int, expanded: int, issues: list, failed_input: bool, cut: bool, failed_reads: int
) -> dict[str, Any]:
    omitted = max(selected - expanded, 0)
    limited = bool(omitted or cut)
    incomplete = bool(issues or failed_input or failed_reads)
    return {
        "fanout_scope": scope,
        "fanout_limit": limit,
        "input_record_count": input_count,
        "input_complete": not (issues or failed_input or cut),
        "input_unreadable": bool(issues or failed_input),
        "input_issues": issues,
        "input_collection_limited": cut,
        "fanout_total": selected,
        "fanout_target_count": expanded,
        "fanout_omitted_count": omitted,
        "failed_operation_count": failed_reads,
        "collection_truncated": limited,
        "fanout_complete": not (limited or incomplete),
        # A normalization gap record is written for this section itself: no coverage row restates it.
        "scoped_gap": True,
    }


def _derived_row(collector: str, name: str, summary: dict[str, Any], *, omitted: int) -> dict[str, Any]:
    limited = summary["collection_truncated"]
    incomplete = bool(summary["input_unreadable"] or summary["failed_operation_count"])
    # ``collection_truncated`` stays off the row: a row that flags it makes the run ``partial`` and must be named
    # in the manifest's coverage gaps, which would make the whole collector incomplete. The section carries it.
    fields = {key: value for key, value in summary.items() if key != "collection_truncated"}
    return {
        SECTION_SCOPED: True,
        "collector": collector,
        "type": "derived",
        "name": f"{name}Fanout",
        "status": "partial" if limited or incomplete else "ok",
        "item_count": 0,
        "rows_collected": summary["fanout_target_count"],
        "error_class": "incomplete_evidence" if incomplete else TRUNCATION_ERROR_CLASS if limited else None,
        "error": (
            f"{name}: some inputs or per-object reads failed."
            if incomplete
            else f"{name}: only {summary['fanout_target_count']} objects were expanded (limit {summary['fanout_limit']}); the rest were not read."
            if limited
            else None
        ),
        "truncation_reason": (REASON_FANOUT_LIMIT if omitted else REASON_INPUT_LIMITED) if limited else None,
        **fields,
    }


def _aggregate_row(
    collector: str,
    name: str,
    endpoint: str,
    api_version: str,
    results: Sequence[ObjectRead],
    started: float,
    *,
    item_count: int,
    failures: Sequence[ObjectRead],
) -> dict[str, Any]:
    status = STATUS_OK
    if failures:
        status = "failed" if len(failures) == len(results) else "partial"
    first = failures[0] if failures else None
    return {
        SECTION_SCOPED: True,
        "collector": collector,
        "type": "graph",
        "name": name,
        "endpoint": endpoint,
        "api_version": api_version,
        "status": status,
        "item_count": item_count,
        "duration_ms": round((time.perf_counter() - started) * 1000, 2),
        "error_class": first.error_class if first else None,
        "error": first.error if first else None,
    }


def assignment_fanout(
    *,
    collector: str,
    client: Any,
    name: str,
    inputs: EndpointInput,
    endpoint_for: Callable[[str], str],
    endpoint_template: str,
    scope: str,
    api_version: str = "v1.0",
    rows_filter: Callable[[dict[str, Any]], bool] | None = None,
    limit: int = ASSIGNMENT_FANOUT_LIMIT,
    completed_reads: Mapping[str, ObjectRead] | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Read assignments for the selected input rows and return the section and its coverage."""
    started = time.perf_counter()
    rows, issues, failed_input, cut = inputs
    selected, input_count = _eligible_inputs(rows, rows_filter)
    targets = [] if (issues or failed_input) else selected[:limit]
    endpoints = [endpoint_for(row["id"]) for row in targets]
    reusable = completed_reads or {}
    unread = [endpoint for endpoint in endpoints if endpoint not in reusable]
    new_results = iter(read_endpoints(client, unread, rows=True, api_version=api_version))
    results = [reusable[endpoint] if endpoint in reusable else next(new_results) for endpoint in endpoints]
    values: list[dict[str, Any]] = []
    failures: list[ObjectRead] = []
    total = 0
    for row, result in zip(targets, results, strict=True):
        if result.status == STATUS_OK and result.rows is not None:
            values.append({"policyId": row["id"], "displayName": row.get("displayName"), "assignments": result.rows})
            total += len(result.rows)
        else:
            failures.append(result)
    summary = _fanout_summary(
        scope=scope, limit=limit, input_count=input_count, selected=len(selected), expanded=len(targets),
        issues=issues, failed_input=failed_input, cut=cut, failed_reads=len(failures),
    )
    omitted = summary["fanout_omitted_count"]
    if failed_input or issues:
        # An unreadable input list must not look like "nothing is assigned".
        section: dict[str, Any] = {"error": f"{scope}: the list to expand could not be read in full.", "error_class": "incomplete_evidence"}
    else:
        section = {"value": values, "fanout": summary, "collection_truncated": summary["collection_truncated"]}
        if summary["collection_truncated"]:
            section["truncation_reason"] = REASON_FANOUT_LIMIT if omitted else REASON_INPUT_LIMITED
    coverage = []
    if targets:
        coverage.append(_aggregate_row(collector, name, endpoint_template, api_version, results, started, item_count=total, failures=failures))
    coverage.append(_derived_row(collector, name, summary, omitted=omitted))
    return section, coverage


def protection_state_fanout(
    *,
    collector: str,
    client: Any,
    name: str,
    source: Any,
    run_dir: Any,
    endpoint_template: str,
    windows_only: Callable[[dict[str, Any]], bool],
    limit: int = DEFENDER_FANOUT_LIMIT,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Read ``windowsProtectionState`` for the Windows managed devices in ``source``.

    A device Intune has no state for (HTTP 404) is recorded as ``not_reported``, not as a failed read: it is
    a fact about the device. Any other error is ``failed``. Only a fixed list of state fields is kept.
    """
    started = time.perf_counter()
    rows, issues, failed_input, cut = input_rows(source, run_dir)
    selected, input_count = _eligible_inputs(rows, windows_only)
    if failed_input or issues:
        # The device list itself is unreadable, so an empty result here would read as "no Windows devices".
        error_section = {
            "error": "The managed device list could not be read in full, so Defender state was not requested.",
            "error_class": "incomplete_evidence",
        }
        if not issues:
            return error_section, []
        # A refused or unreadable chunk: a section-scoped derived row carries the constant-code issues so the gap reaches
        # the section-gap records. The collector status follows the section-scoped rule; nothing is requested.
        summary = _fanout_summary(
            scope="windows_managed_devices", limit=limit, input_count=input_count, selected=0, expanded=0,
            issues=issues, failed_input=failed_input, cut=cut, failed_reads=0,
        )
        return error_section, [_derived_row(collector, name, summary, omitted=0)]
    targets = selected[:limit]
    results = read_endpoints(
        client, [f"/deviceManagement/managedDevices/{row['id']}/windowsProtectionState" for row in targets], rows=False
    )
    values: list[dict[str, Any]] = []
    failures: list[ObjectRead] = []
    ok = 0
    for row, result in zip(targets, results, strict=False):
        base = {"deviceId": row["id"], "deviceName": row.get("deviceName")}
        if result.status == STATUS_OK and isinstance(result.body, Mapping):
            values.append({**base, "read_status": READ_OK, **project(result.body, PROTECTION_FIELDS)})
            ok += 1
        elif result.status == STATUS_NOT_FOUND:
            values.append({**base, "read_status": READ_NOT_REPORTED, "error_class": result.error_class})
        else:
            values.append({**base, "read_status": READ_FAILED, "error_class": result.error_class})
            failures.append(result)
    summary = _fanout_summary(
        scope="windows_managed_devices", limit=limit, input_count=input_count, selected=len(selected), expanded=len(targets),
        issues=issues, failed_input=failed_input, cut=cut, failed_reads=len(failures),
    )
    section: dict[str, Any] = {"value": values, "fanout": summary, "collection_truncated": summary["collection_truncated"]}
    omitted = summary["fanout_omitted_count"]
    if summary["collection_truncated"]:
        section["truncation_reason"] = REASON_FANOUT_LIMIT if omitted else REASON_INPUT_LIMITED
    coverage = []
    if targets:
        coverage.append(_aggregate_row(collector, name, endpoint_template, "v1.0", results, started, item_count=ok, failures=failures))
    coverage.append(_derived_row(collector, name, summary, omitted=omitted))
    return section, coverage
