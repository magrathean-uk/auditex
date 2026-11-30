"""One record key per record in a normalised section: repeats collapse, collisions are kept apart by content.

Shared by the Microsoft 365 engine and the Google Workspace layer (GWS-R2, M365-REPLAY-DEFECTS). The bundle contract
rejects two records with one key (``duplicate_record_key``) and the evidence index holds one row per key, so a list
that repeats a row (paging, casing, a replayed export) must never reach the bundle with two.
"""

from __future__ import annotations

import json
from hashlib import sha256
from typing import Any

from .contracts import _record_key_for_check


def distinct_record_keys(section: str, records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """``records`` with no two sharing a record key (GWS-R2).

    Google can return one id twice in a list (a repeated user, group or Drive file id). The evidence index holds one
    row per record key, so a repeat would leave a finding's evidence ref pointing at the wrong record and the bundle
    failing its contract. The key is the one the contract check reads (``key``, then ``id`` and the other fallbacks).

    - A record identical to an earlier one (same key, same content: a replayed row) is the same evidence and is kept
      once, so no count (super admins, users, files) is inflated by the repeat.
    - Records that share a key but differ are all kept. Which one keeps the bare key, and the suffix each other one
      gets on its ``key`` and ``id``, follow from the records' content, never from their order in the list: the
      record whose canonical content digest sorts first keeps the bare key, each other gets ``~`` and the first eight
      hex characters of its digest (longer if that key is already held). Reordering the list changes no key, finding
      id or evidence ref, so compare and drift see no change.
    """
    keys = [_record_key_for_check(record, section, index) for index, record in enumerate(records)]
    if len(set(keys)) == len(keys):
        return records
    holders: dict[str, list[tuple[str, int]]] = {}
    unique: list[tuple[str, dict[str, Any]]] = []
    for record, key in zip(records, keys, strict=True):
        digest = _record_digest(record)
        if any(seen == digest for seen, _ in holders.get(key, [])):
            continue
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
            if distinct.get("id") not in (None, ""):
                distinct["id"] = f"{distinct['id']}~{suffix}"
            renamed[position] = distinct
    return [renamed.get(position, record) for position, (_, record) in enumerate(unique)]


def _record_digest(record: dict[str, Any]) -> str:
    """The SHA-256 of a record's canonical JSON (sorted keys), the content that orders and names colliding records."""
    text = json.dumps(record, sort_keys=True, ensure_ascii=False, default=str, separators=(",", ":"))
    return sha256(text.encode("utf-8", "surrogatepass")).hexdigest()
