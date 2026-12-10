"""The tenant-text fence an MCP client sees (``mcp_text.fence_tenant_text``), for tests about something else.

``unfenced`` checks every whole fenced string has nothing inside that can end it, then gives the text inside, so a
test of shaping, clipping, paging or path masking can compare tenant text as it was before the fence. Whether each
tenant string is fenced at all is pinned in ``test_mcp_tenant_text_fence.py``.
"""
from __future__ import annotations

from typing import Any

OPEN, CLOSE = "⟦tenant data: ", "⟧"


def unfence(text: str) -> str:
    """The text inside one whole fence (each part of a fenced string paged by offset is fenced on its own); any
    other string unchanged."""
    if not (text.startswith(OPEN) and text.endswith(CLOSE)):
        return text
    inner = text[len(OPEN):-len(CLOSE)]
    assert not {"⟦", "⟧", "\u301a", "\u301b"} & set(inner), inner[:120]
    return inner


def unfenced(value: Any) -> Any:
    """``value`` with every fenced string (keys are never fenced) replaced by the text inside it."""
    if isinstance(value, str):
        return unfence(value)
    if isinstance(value, dict):
        return {key: unfenced(item) for key, item in value.items()}
    if isinstance(value, list):
        return [unfenced(item) for item in value]
    return value
