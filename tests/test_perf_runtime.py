from __future__ import annotations

from collections import UserDict

from azure_tenant_audit.perf_runtime import (
    EndpointAccumulator,
    PageWindow,
    sqlite_bulk_pragmas,
)


def test_endpoint_accumulator_keeps_bounded_sample_and_counts_chunks() -> None:
    acc = EndpointAccumulator(sample_limit=3)
    rows = [{"id": i} for i in range(5)]
    page = acc.add_page(iter(rows), chunk_file="chunks/users-00001.jsonl")
    acc.add_page(({"id": i} for i in range(5, 9)), chunk_file="chunks/users-00002.jsonl")
    payload = acc.payload()
    assert page == rows
    assert page[0] is not rows[0]
    assert page[0] is payload["value"][0]
    assert acc.item_count == 9
    assert acc.page_count == 2
    assert acc.chunk_count == 2
    assert payload["sample_truncated"] is True
    assert [row["id"] for row in payload["value"]] == [0, 1, 2]
    assert payload["chunk_files"] == ["chunks/users-00001.jsonl", "chunks/users-00002.jsonl"]


def test_record_page_copies_only_rows_used_in_the_sample() -> None:
    copied = []

    class Row(UserDict[str, int]):
        def __getitem__(self, key: str) -> int:
            value = super().__getitem__(key)
            copied.append(value)
            return value

    acc = EndpointAccumulator(sample_limit=3)
    acc.record_page(iter([Row(id=0), None, Row(id=1)]), chunk_file="chunks/first.jsonl")
    acc.record_page((Row(id=i) for i in range(2, 5)), chunk_file="chunks/second.jsonl")
    acc.record_page((Row(id=i) for i in range(5, 9)), chunk_file="chunks/third.jsonl")
    acc.record_page(iter([]))

    assert copied == [0, 1, 2]
    assert acc.payload() == {
        "value": [{"id": 0}, {"id": 1}, {"id": 2}],
        "item_count": 9,
        "page_count": 4,
        "sample_truncated": True,
        "chunk_files": ["chunks/first.jsonl", "chunks/second.jsonl", "chunks/third.jsonl"],
        "chunk_count": 3,
    }


def test_page_window_enforces_global_result_limit() -> None:
    window = PageWindow.from_limit(5)
    first, window = window.take([{"id": i} for i in range(3)])
    assert [row["id"] for row in first] == [0, 1, 2]
    assert not window.exhausted
    second, window = window.take([{"id": i} for i in range(3, 10)])
    assert [row["id"] for row in second] == [3, 4]
    assert window.exhausted
    after_exhaustion, window = window.take([{"id": 10}])
    assert after_exhaustion == []
    assert window.exhausted


def test_page_window_starts_exhausted_for_zero_limit() -> None:
    window = PageWindow.from_limit(0)
    assert window.exhausted
    selected, window = window.take([{"id": 0}])
    assert selected == []
    assert window.exhausted


def test_page_window_keeps_every_row_without_a_limit() -> None:
    window = PageWindow.from_limit(None)
    first, window = window.take([{"id": 0}, {"id": 1}])
    second, window = window.take([{"id": 2}, {"id": 3}])
    assert first == [{"id": 0}, {"id": 1}]
    assert second == [{"id": 2}, {"id": 3}]
    assert not window.exhausted


def test_perf_helpers_are_deterministic() -> None:
    assert "PRAGMA synchronous=NORMAL" in sqlite_bulk_pragmas()
