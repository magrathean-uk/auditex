"""Tenant text as valid interchange text.

A JSON ``\\ud800`` escape decodes to a lone UTF-16 surrogate: a Python ``str`` that cannot be encoded as UTF-8, hashed
as text or stored in the evidence index. Tenant text is made valid once, where it enters the run bundle (the offline
sample, each collector's payload, the raw, chunk and export records): every lone surrogate becomes U+FFFD, the Unicode
replacement character, and the rest of the value is unchanged. A high and a low surrogate side by side are one valid
character and are joined into it, not replaced. A repaired dictionary key never overwrites another entry: when its
repaired name is taken it gets a ``~2``, ``~3`` suffix.

With ``escape=True`` (the Google Workspace runs) each lone surrogate becomes a visible escape of its code point,
``<U+D800>``, instead of U+FFFD, so two raw values that differ only in their lone surrogates (``cal\\ud800`` and
``cal\\ud801``) stay two distinct values after repair: ids, record keys, joins and findings never merge them.
"""
from __future__ import annotations

import re
from itertools import islice
from typing import Any

REPLACEMENT = "�"
_SURROGATE = re.compile("[\ud800-\udfff]")
_PAIR_OR_LONE = re.compile("([\ud800-\udbff][\udc00-\udfff])|[\ud800-\udfff]")


def surrogate_escape(code_point: int) -> str:
    """The visible, reversible text written for one lone surrogate under ``escape=True``: ``<U+D800>``."""
    return f"<U+{code_point:04X}>"


def valid_text(value: Any, *, escape: bool = False) -> tuple[Any, int]:
    """``value`` with each lone surrogate in its strings and keys replaced, and how many were replaced.

    A lone surrogate becomes U+FFFD, or with ``escape`` its visible escape ``<U+D800>`` (distinct raw values stay
    distinct). JSON-shaped values only (dicts, lists, tuples, strings, scalars). An unchanged container is returned
    as itself.
    """
    count = 0

    def fix(text: str) -> str:
        nonlocal count
        if _SURROGATE.search(text) is None:
            return text

        def one(match: re.Match[str]) -> str:
            nonlocal count
            pair = match.group(1)
            if pair:
                return chr(0x10000 + ((ord(pair[0]) - 0xD800) << 10) + (ord(pair[1]) - 0xDC00))
            count += 1
            return surrogate_escape(ord(match.group(0))) if escape else REPLACEMENT
        return _PAIR_OR_LONE.sub(one, text)

    def walk(item: Any) -> Any:
        if isinstance(item, str):
            return fix(item)
        if isinstance(item, dict):
            out: dict[Any, Any] | None = None
            taken: set[Any] | None = None
            for index, (key, child) in enumerate(item.items()):
                new_key = fix(key) if isinstance(key, str) else key
                if new_key is not key:
                    # Reserve all clean names, including those after the first repaired key.
                    if taken is None:
                        taken = {name for name in item if not (isinstance(name, str) and _SURROGATE.search(name))}
                    base = new_key
                    suffix = 2
                    while new_key in taken:
                        new_key = f"{base}~{suffix}"
                        suffix += 1
                    taken.add(new_key)
                new_child = walk(child)
                if out is None and (new_key is not key or new_child is not child):
                    out = dict(islice(item.items(), index))
                if out is not None:
                    out[new_key] = new_child
            return item if out is None else out
        if isinstance(item, (list, tuple)):
            children: list[Any] | None = None
            for index, child in enumerate(item):
                new_child = walk(child)
                if children is None and new_child is not child:
                    children = list(islice(item, index))
                if children is not None:
                    children.append(new_child)
            if children is None:
                return item
            return children if isinstance(item, list) else tuple(children)
        return item

    return walk(value), count


def lone_surrogate_note(count: int, escaped: int = 0) -> str:
    """The plain-words data-quality note for ``count`` replaced characters, ``escaped`` of them as ``<U+D800>``."""
    replaced = count - escaped
    parts = []
    if replaced > 0:
        noun = "character" if replaced == 1 else "characters"
        parts.append(f"{replaced} invalid {noun} in tenant text (lone UTF-16 surrogates) replaced with the Unicode "
                     "replacement character U+FFFD before the evidence was saved; the rest of each value is unchanged.")
    if escaped > 0:
        noun = "character" if escaped == 1 else "characters"
        parts.append(f"{escaped} invalid {noun} in tenant text (lone UTF-16 surrogates) written as a visible escape of "
                     "the code point, such as <U+D800>, before the evidence was saved, so values that differed only "
                     "there stay distinct; the rest of each value is unchanged.")
    return " ".join(parts)
