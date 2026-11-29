"""Shared helpers for breach rule modules: snapshot reads, window test and the finding builder."""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any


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
        **engine._metadata_for(rule_id),
    }
    if returned_value is not None:
        row["returned_value"] = returned_value
    return engine._finalize_finding(row)
