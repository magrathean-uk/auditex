from __future__ import annotations

from azure_tenant_audit.collectors.base import run_graph_endpoints


class _LargePagedClient:
    def iter_pages(self, endpoint, params=None):  # noqa: ANN001
        assert endpoint == "/users"
        assert params["$top"] == "100"
        for page_index in range(100):
            start = page_index * 100
            yield {
                "value": [
                    {"id": f"user-{start + offset}", "displayName": f"User {start + offset}"}
                    for offset in range(100)
                ]
            }


def test_run_graph_endpoints_streams_large_tenant_results_into_chunks() -> None:
    chunk_calls: list[tuple[int, int, int, str, str]] = []

    def chunk_writer(collector, name, page_number, records, metadata=None):  # noqa: ANN001
        chunk_calls.append((page_number, metadata["page_number"], len(records), records[0]["id"], records[-1]["id"]))
        return f"chunks/{collector}/{name}-{page_number:05d}.jsonl"

    payload, coverage = run_graph_endpoints(
        "identity",
        _LargePagedClient(),
        {"users": {"endpoint": "/users", "params": {}}},
        top=10_000,
        page_size=100,
        chunk_writer=chunk_writer,
    )

    assert coverage[0]["status"] == "ok"
    assert coverage[0]["item_count"] == 10_000
    assert payload["users"]["item_count"] == 10_000
    assert payload["users"]["sample_truncated"] is True
    assert [row["id"] for row in payload["users"]["value"]] == [f"user-{offset}" for offset in range(20)]
    assert payload["users"]["chunk_files"] == [f"chunks/identity/users-{number:05d}.jsonl" for number in range(1, 101)]
    assert chunk_calls == [
        (number, number, 100, f"user-{(number - 1) * 100}", f"user-{number * 100 - 1}")
        for number in range(1, 101)
    ]
