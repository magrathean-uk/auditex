"""Normalize explicit directory relationship observations and coverage."""
from __future__ import annotations

from typing import Any

from .distinct_records import canonical_text, distinct_record_keys

_RELATIONSHIPS = (("group", "members"), ("group", "owners"), ("application", "owners"))
_OBSERVATION_FIELDS = ("parent_display_name", "parent_app_id", "object_type", "object_display_name")
_EDGE_SECTION = "directory_relationship_objects"
_COVERAGE_SECTION = "directory_relationship_coverage"


def _rows(payload: dict[str, Any], name: str) -> list[dict[str, Any]]:
    section = payload.get(name)
    values = section.get("value") if isinstance(section, dict) else None
    return [row for row in values if isinstance(row, dict)] if isinstance(values, list) else []


def _merge_repeated_edges(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Fill gaps from compatible observations and retain contradictory observations separately."""
    ordered = sorted(
        rows, key=lambda row: (-sum(row[field] not in (None, "") for field in _OBSERVATION_FIELDS), canonical_text(row))
    )
    result: list[dict[str, Any]] = []
    for row in ordered:
        observed = {field: row[field] for field in _OBSERVATION_FIELDS if row[field] not in (None, "")}
        compatible = [
            other for other in result if all(other[field] in (None, "", value) for field, value in observed.items())
        ]
        if compatible:
            for other in compatible:
                other.update(observed)
        else:
            result.append(dict(row))
    return distinct_record_keys(_EDGE_SECTION, result, qualify_id=False)


def normalize_directory_relationships(payload: dict[str, Any]) -> dict[str, dict[str, Any]]:
    sections = {}
    edges: dict[str, dict[str, Any]] = {}
    repeats: dict[str, list[dict[str, Any]]] = {}
    for row in _rows(payload, "directoryRelationships"):
        parent_id, object_id = str(row.get("parentId") or ""), str(row.get("objectId") or "")
        kind, relation = row.get("parentType"), row.get("relation")
        if not parent_id or not object_id or (kind, relation) not in _RELATIONSHIPS:
            continue
        key = f"directory_relationship:{kind}:{relation}:{parent_id}:{object_id}"
        record = {"key": key, "kind": "directory_relationship", "collector": "directory_relationships",
                  "source": "directory_relationships.directoryRelationships", "source_name": "directoryRelationships",
                  "parent_id": parent_id, "parent_type": kind, "parent_display_name": row.get("parentDisplayName"),
                  "parent_app_id": row.get("parentAppId"), "relationship": relation,
                  "object_id": object_id, "object_type": row.get("objectType"), "object_display_name": row.get("displayName")}
        first = edges.setdefault(key, record)
        if first is not record:
            repeats.setdefault(key, [first]).append(record)
    if edges:
        records = []
        for key, record in edges.items():
            records.extend(_merge_repeated_edges(repeats[key]) if key in repeats else (record,))
        sections[_EDGE_SECTION] = {"kind": "directory_relationship", "records": records}

    observations = []
    for row in _rows(payload, "relationshipCoverage"):
        parent_id = str(row.get("parentId") or "")
        kind, relation = row.get("parentType"), row.get("relation")
        if not parent_id or (kind, relation) not in _RELATIONSHIPS:
            continue
        status, count = row.get("status"), row.get("count")
        if status == "failed":
            count = None
        elif status not in ("ok", "partial") or type(count) is not int or count < 0:
            status, count = "unknown", None
        observations.append({
            "key": f"directory_relationship_coverage:{kind}:{relation}:{parent_id}",
            "kind": "directory_relationship_coverage", "collector": "directory_relationships",
            "source": "directory_relationships.relationshipCoverage", "parent_id": parent_id,
            "parent_type": kind, "relationship": relation, "status": status, "count": count,
        })
    if observations:
        sections[_COVERAGE_SECTION] = {"kind": "directory_relationship_coverage", "records": observations}
    return sections
