"""Repeated and conflicting rows: identical repeats collapse, conflicts are explicit, collisions are kept apart by content.

Shared by the Microsoft 365 engine and the Google Workspace layer (GWS-R2, M365-REPLAY-DEFECTS). The bundle contract
rejects two records with one key (``duplicate_record_key``) and the evidence index holds one row per key, so a list
that repeats a row (paging, casing, a replayed export) must never reach the bundle with two.

Three tools, applied in this order by the Microsoft 365 normaliser:

- :func:`collapse_repeated_rows` drops a raw row identical to an earlier one before anything reads it, so a repeat
  changes no record key, finding id, count or evidence ref.
- :func:`resolve_conflicting_rows` handles distinct raw rows that carry one provider id (a user's directory id, a role
  assignment id) that other sections join on: one row wins by content order and the caller records the conflict as a
  normalisation issue, so the id is never rewritten and the read says it is incomplete.
- :func:`distinct_record_keys` is the last guard on a normalised section: distinct records that still share a key are
  kept apart by a content suffix on the key.
"""

from __future__ import annotations

import json
from collections import Counter
from hashlib import sha256
from typing import Any

from .contracts import _record_key_for_check

# Raw fields that name the object a row describes, in the order the normalisers read them. A row with none of them (a
# usage report row, a fan-out wrapper) is never collapsed: its records are keyed by position and cannot collide.
_ROW_IDENTITY_FIELDS = ("id", "Identity", "Id", "Guid", "ExternalDirectoryObjectId", "DomainName", "Name")


def canonical_text(value: Any) -> str:
    """Canonical JSON (sorted keys, compact): the content that orders, compares and names rows and records."""
    return json.dumps(value, sort_keys=True, ensure_ascii=False, default=str, separators=(",", ":"))


def _row_identity(row: dict[str, Any]) -> tuple[str, str] | None:
    for field in _ROW_IDENTITY_FIELDS:
        value = row.get(field)
        if isinstance(value, (str, int)) and not isinstance(value, bool) and value != "":
            return field, str(value)
    return None


def collapse_repeated_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """``rows`` without a row identical to an earlier one that names the same object; the first of each is kept in place.

    Only rows that name an object (``_ROW_IDENTITY_FIELDS``) are compared, and only against rows naming the same one, so
    a list with no repeated identity is returned as it is without serialising a row.
    """
    if len(rows) < 2:
        return rows
    identities = [_row_identity(row) for row in rows]
    counts = Counter(identity for identity in identities if identity is not None)
    if all(count == 1 for count in counts.values()):
        return rows
    seen: set[tuple[tuple[str, str], str]] = set()
    kept: list[dict[str, Any]] = []
    for row, identity in zip(rows, identities, strict=True):
        if identity is None or counts[identity] == 1:
            kept.append(row)
            continue
        marker = (identity, canonical_text(row))
        if marker in seen:
            continue
        seen.add(marker)
        kept.append(row)
    return kept


def resolve_conflicting_rows(
    rows: list[dict[str, Any]], field: str = "id"
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """One row per provider id: ``(rows, issue)``, where ``issue`` describes any conflict and is ``None`` without one.

    Call after :func:`collapse_repeated_rows`, so rows sharing ``field`` differ. The row whose canonical content sorts
    first wins and takes the place of the first row with that id; the others are dropped. The id is never rewritten:
    other sections join on it. Content order, never list order, decides, so a reordered read gives the same winner.
    The caller records the issue so the read is incomplete and every rule built on it says so.
    """
    ids = [row.get(field) if isinstance(row.get(field), str) and row.get(field) else None for row in rows]
    counts = Counter(value for value in ids if value is not None)
    shared = {value for value, count in counts.items() if count > 1}
    if not shared:
        return rows, None
    winners: dict[str, tuple[str, dict[str, Any]]] = {}
    for row, value in zip(rows, ids, strict=True):
        if value in shared:
            text = canonical_text(row)
            if value not in winners or text < winners[value][0]:
                winners[value] = (text, row)
    kept: list[dict[str, Any]] = []
    placed: set[str] = set()
    for row, value in zip(rows, ids, strict=True):
        if value not in shared:
            kept.append(row)
        elif value not in placed:
            placed.add(value)
            kept.append(winners[value][1])
    issue = {
        "code": "conflicting_rows",
        "field": field,
        "conflicting_ids": len(shared),
        "dropped_rows": len(rows) - len(kept),
    }
    return kept, issue


def distinct_record_keys(
    section: str, records: list[dict[str, Any]], *, qualify_id: bool = True
) -> list[dict[str, Any]]:
    """``records`` with no two sharing a record key (GWS-R2).

    Google can return one id twice in a list (a repeated user, group or Drive file id). The evidence index holds one
    row per record key, so a repeat would leave a finding's evidence ref pointing at the wrong record and the bundle
    failing its contract. The key is the one the contract check reads (``key``, then ``id`` and the other fallbacks).

    - A record identical to an earlier one (same key, same content: a replayed row) is the same evidence and is kept
      once, so no count (super admins, users, files) is inflated by the repeat.
    - Records that share a key but differ are all kept. Which one keeps the bare key, and the suffix each other one
      gets on its ``key`` (and on its ``id`` when ``qualify_id``), follow from the records' content, never from their
      order in the list: the record whose canonical content digest sorts first keeps the bare key, each other gets
      ``~`` and the first eight hex characters of its digest (longer if that key is already held). Reordering the list
      changes no key, finding id or evidence ref, so compare and drift see no change.

    The Microsoft 365 engine passes ``qualify_id=False``: a record's ``id`` is the provider's identifier, which other
    sections and findings join on, so only the record key is qualified.
    """
    keys = [_record_key_for_check(record, section, index) for index, record in enumerate(records)]
    if len(set(keys)) == len(keys):
        return records
    holders: dict[str, list[tuple[str, int]]] = {}
    seen: set[tuple[str, str]] = set()
    unique: list[tuple[str, dict[str, Any]]] = []
    for record, key in zip(records, keys, strict=True):
        digest = _record_digest(record)
        if (key, digest) in seen:
            continue
        seen.add((key, digest))
        holders.setdefault(key, []).append((digest, len(unique)))
        unique.append((key, record))
    taken = {key for key, _ in unique}
    renamed: dict[int, dict[str, Any]] = {}
    for key, group in holders.items():
        if len(group) < 2:
            continue
        for digest, position in sorted(group)[1:]:
            width = 8
            while f"{key}~{digest[:width]}" in taken and width < len(digest):
                width += 4
            suffix = digest[:width]
            taken.add(f"{key}~{suffix}")
            record = unique[position][1]
            distinct = {**record, "key": f"{key}~{suffix}"}
            if qualify_id and distinct.get("id") not in (None, ""):
                distinct["id"] = f"{distinct['id']}~{suffix}"
            renamed[position] = distinct
    return [renamed.get(position, record) for position, (_, record) in enumerate(unique)]


def _record_digest(record: dict[str, Any]) -> str:
    """The SHA-256 of a record's canonical JSON (sorted keys), the content that orders and names colliding records."""
    return sha256(canonical_text(record).encode("utf-8", "surrogatepass")).hexdigest()
