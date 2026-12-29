"""Review lane compare-bundle-mcp: the explorer's accessible labels make no assurance claim (legal item L3)."""

from __future__ import annotations

from html.parser import HTMLParser
from pathlib import Path

EXPLORER = Path(__file__).resolve().parents[1] / "src" / "auditex" / "explorer_assets" / "explorer.html"


def test_the_explorer_run_list_is_labelled_run_checks_not_guarantees() -> None:
    html = EXPLORER.read_text(encoding="utf-8")
    lists = []

    class RunCheckList(HTMLParser):
        def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
            attributes = dict(attrs)
            if attributes.get("id") == "ax-guarantees":
                lists.append((tag, attributes.get("aria-label")))

    RunCheckList().feed(html)
    assert lists == [("ul", "Run checks")]
    assert "guarantees" not in html.lower().replace("ax-guarantees", "")
