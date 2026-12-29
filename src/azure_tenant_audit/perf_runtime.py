from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any


@dataclass
class EndpointAccumulator:
    """Bounded-memory collector helper for paged Graph responses.

    It keeps a small representative sample while allowing full rows to be written to
    chunk files. Coverage can then record item counts, page counts, chunk counts, and
    truncation without retaining every tenant row in memory.
    """

    sample_limit: int = 20
    item_count: int = 0
    page_count: int = 0
    chunk_files: list[str] = field(default_factory=list)
    sample: list[dict[str, Any]] = field(default_factory=list)

    def add_page(self, rows: Iterable[Mapping[str, Any]], *, chunk_file: str | None = None) -> list[dict[str, Any]]:
        page_rows = [dict(row) for row in rows if isinstance(row, Mapping)]
        self._record_page_counts(len(page_rows), chunk_file)
        if len(self.sample) < self.sample_limit:
            self.sample.extend(page_rows[: self.sample_limit - len(self.sample)])
        return page_rows

    def record_page(self, rows: Iterable[Mapping[str, Any]], *, chunk_file: str | None = None) -> None:
        """Count the page and copy only the rows needed to fill the sample."""
        sample_space = self.sample_limit - len(self.sample)
        page_sample = []
        item_count = 0
        for row in rows:
            if isinstance(row, Mapping):
                item_count += 1
                if len(page_sample) < sample_space:
                    page_sample.append(dict(row))
        self._record_page_counts(item_count, chunk_file)
        self.sample.extend(page_sample)

    def _record_page_counts(self, item_count: int, chunk_file: str | None) -> None:
        self.page_count += 1
        self.item_count += item_count
        if chunk_file:
            self.chunk_files.append(str(chunk_file))

    @property
    def chunk_count(self) -> int:
        return len(self.chunk_files)

    @property
    def sample_truncated(self) -> bool:
        return self.item_count > len(self.sample)

    def payload(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "value": self.sample,
            "item_count": self.item_count,
            "page_count": self.page_count,
            "sample_truncated": self.sample_truncated,
        }
        if self.chunk_files:
            result["chunk_files"] = list(self.chunk_files)
            result["chunk_count"] = self.chunk_count
        return result


@dataclass(frozen=True)
class PageWindow:
    requested_limit: int
    remaining: int

    @classmethod
    def from_limit(cls, limit: int | None) -> PageWindow:
        if limit is None:
            return cls(requested_limit=-1, remaining=-1)
        normalized = max(int(limit), 0)
        return cls(requested_limit=normalized, remaining=normalized)

    @property
    def exhausted(self) -> bool:
        return self.remaining == 0

    def take(self, rows: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], PageWindow]:
        if self.remaining < 0:
            return rows, self
        selected = rows[: self.remaining]
        return selected, PageWindow(self.requested_limit, max(self.remaining - len(selected), 0))


def sqlite_bulk_pragmas() -> tuple[str, ...]:
    """Pragmas appropriate while rebuilding the local evidence index."""

    return (
        "PRAGMA journal_mode=WAL",
        "PRAGMA synchronous=NORMAL",
        "PRAGMA temp_store=MEMORY",
    )
