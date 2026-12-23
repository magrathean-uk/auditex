"""Bounded reading of the two operator lists, sensitive users and partner domains.

Each list gives its own normaliser and error. Neither source text nor a file path may enter an error.
"""
from __future__ import annotations

import json
from bisect import bisect_right
from collections.abc import Callable
from pathlib import Path

MAX_BYTES = 256 * 1024
MAX_ENTRIES = 10_000


def _json_entries(text: str, error: Callable[[int, str], ValueError], entry_kind: str) -> list[tuple[int, str]]:
    """Decode entries separately to retain physical line numbers without echoing JSON errors."""
    decoder = json.JSONDecoder()
    pos = text.index("[") + 1
    newlines = [index for index, char in enumerate(text) if char == "\n"]

    def line_at(index: int) -> int:
        return bisect_right(newlines, index - 1) + 1

    entries: list[tuple[int, str]] = []
    while True:
        while pos < len(text) and text[pos] in " \t\r\n":
            pos += 1
        line = line_at(pos)
        if pos < len(text) and text[pos] == "]" and not entries:
            pos += 1
            break
        try:
            entry, end = decoder.raw_decode(text, pos)
        except json.JSONDecodeError as exc:
            raise error(exc.lineno, "invalid JSON array") from None
        except (ValueError, RecursionError):
            raise error(line, "invalid JSON array") from None
        if not isinstance(entry, str):
            raise error(line, f"expected {entry_kind} string")
        entries.append((line, entry))
        if len(entries) > MAX_ENTRIES:
            raise error(line, "too many entries (maximum 10000)")
        pos = end
        while pos < len(text) and text[pos] in " \t\r\n":
            pos += 1
        if pos < len(text) and text[pos] == "]":
            pos += 1
            break
        if pos >= len(text) or text[pos] != ",":
            raise error(line_at(pos), "invalid JSON array")
        pos += 1
    while pos < len(text) and text[pos] in " \t\r\n":
        pos += 1
    if pos < len(text):
        raise error(line_at(pos), "unexpected text after JSON array")
    return entries


def parse_operator_list(
    data: bytes, normalise: Callable[[str, int], str], error: Callable[[int, str], ValueError], entry_kind: str,
) -> tuple[str, ...]:
    """The sorted unique normalised entries of captured input bytes, without reopening the source."""
    if len(data) > MAX_BYTES:
        raise error(1, "file exceeds 256 KiB")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeError as exc:
        raise error(exc.object[:exc.start].count(b"\n") + 1, "expected UTF-8") from None
    if "\x00" in text:
        raise error(text.count("\n", 0, text.index("\x00")) + 1, "NUL is not allowed")
    entries = _json_entries(text, error, entry_kind) if text.lstrip(" \t\r\n").startswith("[") else [
        (line, entry.rstrip("\r")) for line, entry in enumerate(text.split("\n"), 1) if entry.strip()
    ]
    if not entries:
        raise error(1, "empty list")
    if len(entries) > MAX_ENTRIES:
        raise error(entries[MAX_ENTRIES][0], "too many entries (maximum 10000)")
    return tuple(sorted({normalise(entry, line) for line, entry in entries}))


def read_operator_list(path: str | Path, field: str, error: Callable[[int, str], ValueError]) -> bytes:
    """Open once, read only. A path the guard refuses for any other reason stays an ``UnsafeRunFileError``."""
    from .guarded_io import UnsafeRunFileError, read_guarded_bytes
    if path == "":
        raise error(1, "unable to read a regular local file")
    try:
        return read_guarded_bytes(path, field=field, max_bytes=MAX_BYTES)
    except UnsafeRunFileError as exc:
        reason = {"type": "expected a regular file", "oversize": "file exceeds 256 KiB"}.get(exc.reason)
        if reason is None:
            raise
        raise error(1, reason) from None
    except (OSError, ValueError, RuntimeError):
        raise error(1, "unable to read a regular local file") from None
