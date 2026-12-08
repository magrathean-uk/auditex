"""Shared helpers for breach rule modules: snapshot reads, window test and the finding builder."""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from typing import Any

from . import ENTRA_FREE_RETENTION_DAYS

# Clock skew and second truncation can make a complete read fractionally shorter than the requested interval.
AUDIT_SPAN_TOLERANCE = timedelta(hours=1)


def records(snapshot: dict[str, Any], section: str) -> list[dict[str, Any]] | None:
    """A normalised section's records, or ``None`` when the section is absent (the rule is then not assessed)."""
    payload = snapshot.get(section)
    if not isinstance(payload, dict):
        return None
    rows = payload.get("records")
    return [row for row in rows if isinstance(row, dict)] if isinstance(rows, list) else []


def parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def within_window(value: Any, *, now: datetime, window_days: int) -> bool:
    moment = parse_time(value)
    return moment is not None and now - timedelta(days=window_days) <= moment <= now + timedelta(days=1)


def audit_window_record(rows: list[dict[str, Any]]) -> dict[str, Any] | None:
    return next((row for row in rows if row.get("kind") == "breach_audit_window"), None)


def audit_bounds(window: dict[str, Any]) -> tuple[datetime, datetime] | None:
    start, end = parse_time(window.get("window_start")), parse_time(window.get("window_end"))
    return None if start is None or end is None or start >= end else (start, end)


def audit_retention(window: dict[str, Any]) -> int:
    value = window.get("retention_days")
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else ENTRA_FREE_RETENTION_DAYS


def covered_audit_interval(window: dict[str, Any]) -> tuple[datetime, datetime] | None:
    bounds = audit_bounds(window)
    if bounds is None:
        return None
    start, end = bounds
    covered = parse_time(window.get("covered_start"))
    if covered is None and window.get("covered_start") is not None:
        return None
    try:
        retained_from = end - timedelta(days=audit_retention(window))
    except OverflowError:  # a retention reaching before the calendar starts retains the whole window (M18-T03d)
        retained_from = start
    return max(covered or start, start, retained_from), end


def audit_span_contains(start: datetime, end: datetime, *, rule_start: datetime, rule_end: datetime) -> bool:
    return start <= rule_start + AUDIT_SPAN_TOLERANCE and end + AUDIT_SPAN_TOLERANCE >= rule_end


def audit_streams_complete(
    window: dict[str, Any],
    names: Iterable[str],
    *,
    ignore_case: bool = False,
    allow_partial_window: bool = False,
) -> bool:
    """Check the rule's streams after its interval and malformed rows have been considered separately.

    A different stream can account for a section-wide gap. Callers that already check retention and covered
    bounds can also accept a partial window with no read error or truncation.
    """
    state = window.get("state")
    streams = window.get("activities")
    if state not in ("read", "partial") or not isinstance(streams, list) or not all(
        isinstance(stream, dict) and isinstance(stream.get("activity"), str) for stream in streams
    ):
        return False

    def key(name: str) -> str:
        return name.casefold() if ignore_case else name

    expected = Counter(key(name) for name in names)
    selected = [(name, stream) for stream in streams if (name := key(stream["activity"])) in expected]
    if Counter(name for name, _ in selected) != expected:
        return False

    def incomplete(stream: dict[str, Any]) -> bool:
        return stream.get("status") != "ok" or stream.get("collection_truncated", False) is not False

    if any(incomplete(stream) for _, stream in selected):
        return False
    cut = window.get("collection_truncated", False)
    if not isinstance(cut, bool) or (cut and not any(stream.get("collection_truncated") is True for stream in streams)):
        return False
    return ((state == "read" or allow_partial_window) and not window.get("error_class")) or any(
        incomplete(stream) for stream in streams
    )


def finding(
    *,
    finding_id: str,
    rule_id: str,
    severity: str,
    title: str,
    collector: str,
    section: str,
    record: dict[str, Any],
    affected: list[str],
    returned_value: Any = None,
    supporting_evidence: tuple[str, dict[str, Any], str] | None = None,
) -> dict[str, Any]:
    # Imported here: findings.py imports this package, so a module-level import would be circular.
    from .. import findings as engine

    row: dict[str, Any] = {
        "id": finding_id,
        "rule_id": rule_id,
        "severity": severity,
        "category": "persistence",
        "title": title,
        "status": "open",
        "collector": collector,
        "affected_objects": affected,
        "evidence": record,
        "evidence_refs": engine._normalized_evidence_refs(section, record, collector),
        **engine._metadata_for(rule_id, severity=severity),
    }
    if supporting_evidence is not None:
        row["evidence_refs"].extend(engine._normalized_evidence_refs(*supporting_evidence))
    if returned_value is not None:
        row["returned_value"] = returned_value
    return engine._finalize_finding(row)
