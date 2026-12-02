"""The Google Workspace identity grammar the collectors, the normaliser and the SCuBA projection share."""
from __future__ import annotations

from typing import Any


def identity_key(value: Any) -> bool:
    """An opaque Google join key (a user id, a primary address, an OU path): any string that is not empty or all
    blank and holds no lone surrogate.

    These values are keyed pseudonyms (or joined to a Directory id) before any rule reads them, so their text is never
    judged: a format or control character (zero-width, bidi, line separator, NUL) is just part of the key. Lone
    surrogates are escaped at ingest, so a read never fails this on them.
    """
    return (isinstance(value, str) and bool(value.strip())
            and not any("\ud800" <= char <= "\udfff" for char in value))


def org_unit_path(value: Any) -> bool:
    """A Directory ``orgUnitPath``: an identity key starting with ``/`` with no empty, ``.`` or ``..`` segment."""
    return (identity_key(value) and value.startswith("/")
            and (value == "/" or all(part not in ("", ".", "..") for part in value[1:].split("/"))))
