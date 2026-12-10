"""Strict JSON parsing hooks: duplicate keys and NaN or Infinity constants are errors."""
from __future__ import annotations

import hashlib
import re
from typing import Any

# A key from a parsed file is named in an error only when it is a short plain identifier: an error can reach an MCP
# client outside any tenant-data fence, so other keys are named by their length and hash (review M19-REV1, M3).
_PLAIN_KEY = re.compile(r"[A-Za-z0-9_.-]{1,40}\Z")


def key_label(key: str) -> str:
    """How an error names a key copied from a parsed file: the key when it is a short plain identifier, else
    ``<key not shown: N chars, sha256 X>`` (the first 12 hex digits of the key's UTF-8 SHA-256)."""
    if _PLAIN_KEY.fullmatch(key):
        return key
    digest = hashlib.sha256(key.encode("utf-8", errors="surrogatepass")).hexdigest()[:12]
    return f"<key not shown: {len(key)} chars, sha256 {digest}>"


def strict_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """``object_pairs_hook`` that rejects a repeated key in one JSON object."""
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key_label(key)}")
        result[key] = value
    return result


def reject_json_constant(value: str) -> None:
    """``parse_constant`` hook that rejects ``NaN``, ``Infinity`` and ``-Infinity``."""
    raise ValueError(f"invalid JSON constant: {value}")
