from __future__ import annotations

import pytest

from azure_tenant_audit.collectors.ediscovery import EDiscoveryCollector
from azure_tenant_audit.collectors.purview import PurviewCollector


class _FakeGraphClient:
    def __init__(self, responses: dict[str, list[dict[str, object]]]) -> None:
        self.responses = responses
        self.calls: list[tuple[str, tuple[tuple[str, object], ...]]] = []

    def get_all(self, path: str, params: dict[str, object] | None = None) -> list[dict[str, object]]:
        self.calls.append((path, tuple(sorted((params or {}).items()))))
        return list(self.responses.get(path, []))


PURVIEW_INVENTORY = {"purviewReadiness", "retentionLabels", "retentionPolicies", "dlpPolicies"}
PURVIEW_EXPORT = {"auditLogJobs", "auditLogExports"}
EDISCOVERY_INVENTORY = {"caseOverview", "searchList", "holdList"}
EDISCOVERY_EXPORT = {"exportJobs", "reviewSets"}


def _run(collector, plane: str, **context):
    return collector.run(
        {"client": _FakeGraphClient(responses={}), "top": 10, "page_size": 2, "plane": plane, "audit_logger": None, **context}
    )


@pytest.mark.parametrize(("collector", "inventory", "export"), [
    (PurviewCollector(), PURVIEW_INVENTORY, PURVIEW_EXPORT),
    (EDiscoveryCollector(), EDISCOVERY_INVENTORY, EDISCOVERY_EXPORT),
])
def test_retired_export_operations_belong_to_the_export_plane(collector, inventory, export) -> None:
    assert set(_skips(_run(collector, "inventory"))) == inventory
    for plane in ("full", "export"):
        result = _run(collector, plane)
        assert set(_skips(result)) == inventory | export
        assert inventory | export <= set(result.payload)


@pytest.mark.parametrize(("collector", "operations"), [
    (PurviewCollector(), PURVIEW_EXPORT),
    (EDiscoveryCollector(), EDISCOVERY_EXPORT),
])
def test_an_export_an_older_run_completed_keeps_its_answer_on_resume(collector, operations) -> None:
    state = {name: {"status": "ok", "item_count": 2, "command": "m365 constructed list"} for name in operations}
    result = _run(collector, "full", operation_checkpoint_state=state)

    assert result.status == "ok"
    rows = {row["name"]: row for row in result.coverage if row.get("checkpoint_resume")}
    assert set(rows) == operations
    for name in operations:
        assert (rows[name]["status"], rows[name]["item_count"]) == ("ok", 2)
        assert result.payload[name]["source"] == "checkpoint" and result.payload[name]["item_count"] == 2


@pytest.mark.parametrize(("collector", "operation", "section"), [
    ("purview", "auditLogJobs", "purview_audit_jobs"),
    ("purview", "auditLogExports", "purview_audit_exports"),
    ("ediscovery", "reviewSets", "ediscovery_review_sets"),
])
@pytest.mark.parametrize("row", [{"id": "job-1", "source": "legacy"}, {"name": "job-1"}])
def test_replay_normalises_retired_export_rows_with_their_collector_source(collector, operation, section, row) -> None:
    from azure_tenant_audit.normalize import build_normalized_snapshot

    payload = {collector: {operation: {"value": [{**row, "status": "completed"}]}}}
    snapshot = build_normalized_snapshot(tenant_name="acme", run_id="run-1", collector_payloads=payload)

    (record,) = snapshot[section]["records"]
    assert record["source"] == f"{collector}.{operation}"
    assert record["id"] == "job-1" and record["status"] == "completed"


def test_ediscovery_keeps_no_search_query_or_export_file_details(tmp_path) -> None:
    from azure_tenant_audit.data_minimisation import minimise_user_text

    base = "/security/cases/ediscoveryCases"
    responses = {
        base: [{"id": "c1", "displayName": "Matter", "status": "active", "description": "constructed secret matter"}],
        f"{base}/c1/searches": [{"id": "s1", "displayName": "Mailboxes", "contentQuery": "constructed secret query"}],
        f"{base}/c1/operations": [{"id": "o1", "action": "exportResult", "status": "succeeded", "exportFileMetadata": [
            {"fileName": "constructed secret.zip", "downloadUrl": "https://example.com/constructed-secret"}]}],
    }
    context = {"top": None, "page_size": 100, "plane": "inventory", "audit_logger": None}
    inline = EDiscoveryCollector().run({"client": _FakeGraphClient(responses), **context}).payload
    chunked = EDiscoveryCollector().run({
        "client": _PagedGraphClient(responses), **context, "chunk_writer": _chunk_writer(tmp_path), "run_dir": tmp_path,
    }).payload
    replayed = minimise_user_text({"ediscovery": {
        "cases": {"value": responses[base]},
        "case_c1": {"searches": {"value": responses[f"{base}/c1/searches"]},
                    "operations": {"value": responses[f"{base}/c1/operations"]}},
    }})["ediscovery"]

    written = "".join(path.read_text(encoding="utf-8") for path in tmp_path.rglob("*.jsonl"))
    assert "s1" in written and "secret" not in written
    for payload in (inline, chunked, replayed):
        assert "secret" not in str(payload)
        assert payload["cases"]["value"] == [{"id": "c1", "displayName": "Matter", "status": "active"}]
        assert payload["case_c1"]["searches"]["value"] == [{"id": "s1", "displayName": "Mailboxes"}]
        assert payload["case_c1"]["operations"]["value"] == [{"id": "o1", "action": "exportResult", "status": "succeeded"}]


# ----- R107: the retired CLI operations are named skips, not command_not_found failures -----


@pytest.mark.parametrize("children", [0, 1, 30])
def test_ediscovery_replay_projects_case_rows_once_without_needing_children(monkeypatch, children):
    from azure_tenant_audit import data_minimisation

    payload = {
        "cases": {"value": [{"id": "c1", "displayName": "Matter", "description": "synthetic private matter"}]},
        **{f"case_{i}": {"searches": {"error_class": "insufficient_permissions"}} for i in range(children)},
    }
    original = data_minimisation.minimise_ediscovery_cases
    visited = []

    def observe(rows):
        visited.append(rows)
        return original(rows)

    monkeypatch.setattr(data_minimisation, "minimise_ediscovery_cases", observe)
    replayed = data_minimisation.minimise_user_text(payload)
    assert len(visited) == 1
    assert replayed["cases"]["value"] == [{"id": "c1", "displayName": "Matter"}]
    assert payload["cases"]["value"][0]["description"] == "synthetic private matter"
    assert all(replayed[f"case_{i}"]["searches"]["error_class"] == "insufficient_permissions" for i in range(children))
    assert data_minimisation.minimise_user_text(replayed) == replayed


def _skips(result) -> dict[str, dict[str, object]]:
    return {row["name"]: row for row in result.coverage if row.get("type") == "command"}


def test_r107_purview_records_retired_cli_operations_as_named_skips() -> None:
    result = PurviewCollector().run({"plane": "inventory", "audit_logger": None})

    rows = _skips(result)
    for name in ("retentionLabels", "retentionPolicies", "dlpPolicies"):
        assert rows[name]["status"] == "skipped", name
        assert rows[name]["reason"] == "m365_cli_not_used"
        assert rows[name]["error_class"] is None
    assert result.status == "ok"


def test_r107_ediscovery_records_retired_cli_operations_as_named_skips() -> None:
    result = EDiscoveryCollector().run(
        {"client": _FakeGraphClient(responses={}), "top": None, "page_size": None, "plane": "inventory", "audit_logger": None}
    )

    rows = _skips(result)
    for name in ("caseOverview", "searchList", "holdList"):
        assert rows[name]["status"] == "skipped", name
        assert rows[name]["reason"] == "m365_cli_not_used"
        assert rows[name]["error_class"] is None
    assert result.status == "ok"


# ----- R108: the case fan-out reads every case of a chunked list and the Graph cases are normalised -----


class _PagedGraphClient(_FakeGraphClient):
    """Pages lists through ``iter_pages`` so the collector streams them to chunk files, as a live run does."""

    def iter_pages(self, endpoint: str, params: dict[str, object] | None = None):
        self.calls.append((endpoint, tuple(sorted((params or {}).items()))))
        rows = list(self.responses.get(endpoint, []))
        for start in range(0, max(len(rows), 1), 100):
            yield {"value": rows[start:start + 100]}

    def iter_items(self, endpoint: str, params: dict[str, object] | None = None, result_limit: int | None = None):
        rows = list(self.responses.get(endpoint, []))
        return iter(rows if result_limit is None else rows[:result_limit])

    def get_json(self, path: str, params: object = None, full_url: bool = False) -> dict[str, object]:
        return {"value": []}


def _chunk_writer(root):
    import json

    def write(collector: str, name: str, page: int, rows: list[dict[str, object]], metadata: object = None) -> str:
        relative = f"chunks/{collector}/{name}-{page:05d}.jsonl"
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
        return relative

    return write


def _run_cases(tmp_path, count: int):
    cases = [{"id": f"case-{index}", "displayName": f"Case {index}", "status": "active"} for index in range(count)]
    client = _PagedGraphClient(responses={"/security/cases/ediscoveryCases": cases})
    result = EDiscoveryCollector().run(
        {
            "client": client,
            "top": None,
            "page_size": 100,
            "plane": "inventory",
            "audit_logger": None,
            "chunk_writer": _chunk_writer(tmp_path),
            "run_dir": tmp_path,
        }
    )
    return result


def test_r108_case_fanout_reads_every_case_of_a_chunked_list(tmp_path) -> None:
    result = _run_cases(tmp_path, 25)

    assert result.payload["cases"]["item_count"] == 25
    assert len(result.payload["cases"]["value"]) < 25  # only the inline sample is kept in the payload
    assert len([name for name in result.payload if name.startswith("case_")]) == 25
    assert not [row for row in result.coverage if row.get("collection_truncated")]


def test_r108_case_fanout_past_its_limit_records_a_gap(tmp_path) -> None:
    from azure_tenant_audit.collectors.ediscovery import CASE_FANOUT_LIMIT

    result = _run_cases(tmp_path, CASE_FANOUT_LIMIT + 3)

    assert len([name for name in result.payload if name.startswith("case_")]) == CASE_FANOUT_LIMIT
    (gap,) = [row for row in result.coverage if row.get("collection_truncated")]
    assert gap["type"] == "derived" and gap["fanout_total"] == CASE_FANOUT_LIMIT + 3


@pytest.mark.parametrize("extra", [0, 1])
def test_ediscovery_fanout_limits_distinct_case_ids_in_first_seen_order(tmp_path, extra):
    from azure_tenant_audit.collectors.ediscovery import CASE_FANOUT_LIMIT

    base = "/security/cases/ediscoveryCases"
    ids = ["a", "A", *[str(i) for i in range(CASE_FANOUT_LIMIT + extra - 2)]]
    cases = [{"id": case_id} for case_id in [ids[0], ids[0], *ids[1:]]]
    client = _PagedGraphClient({base: cases})
    result = EDiscoveryCollector().run({
        "client": client, "run_dir": tmp_path, "chunk_writer": _chunk_writer(tmp_path), "page_size": 100,
    })

    assert [path for path, _ in client.calls if path.endswith("/searches")] == [
        f"{base}/{case_id}/searches" for case_id in ids[:CASE_FANOUT_LIMIT]
    ]
    gaps = [row for row in result.coverage if row.get("collection_truncated")]
    assert [row["fanout_total"] for row in gaps] == ([len(ids)] if extra else [])


def test_r108_graph_cases_and_searches_are_normalised() -> None:
    from azure_tenant_audit.normalize import build_normalized_snapshot

    payload = {
        "cases": {"value": [{"id": "case-1", "displayName": "Board matter", "status": "active", "createdDateTime": "2026-11-01T00:00:00Z"}]},
        "case_case-1": {
            "searches": {"value": [{"id": "search-1", "displayName": "Mailboxes"}]},
            "operations": {"value": []},
        },
    }
    snapshot = build_normalized_snapshot(tenant_name="acme", run_id="run-1", collector_payloads={"ediscovery": payload})

    (case,) = snapshot["ediscovery_cases"]["records"]
    assert case["id"] == "case-1" and case["display_name"] == "Board matter" and case["status"] == "active"
    (search,) = snapshot["ediscovery_searches"]["records"]
    assert search["id"] == "search-1" and search["case_id"] == "case-1"


@pytest.mark.parametrize(
    ("first", "second"),
    [("c1", "c2"), ("c:a", "c_a"), ("Case-A", "case-a")],
)
def test_each_case_streams_its_searches_to_its_own_chunk_files(tmp_path, first: str, second: str) -> None:
    """Bot review of PR #148: two cases must not share, and overwrite, one searches or operations chunk file.

    Case ids that sanitise to the same file name, or differ only in case, still get their own files.
    """
    from azure_tenant_audit.normalize import build_normalized_snapshot

    base = "/security/cases/ediscoveryCases"
    client = _PagedGraphClient(
        responses={
            base: [{"id": first, "displayName": "One"}, {"id": second, "displayName": "Two"}],
            f"{base}/{first}/searches": [{"id": "s1", "displayName": "First"}],
            f"{base}/{second}/searches": [{"id": "s2", "displayName": "Second"}],
            f"{base}/{first}/operations": [{"id": "o1", "action": "estimateStatistics"}],
            f"{base}/{second}/operations": [{"id": "o2", "action": "estimateStatistics"}],
        }
    )
    result = EDiscoveryCollector().run(
        {
            "client": client,
            "top": None,
            "page_size": 100,
            "plane": "inventory",
            "audit_logger": None,
            "chunk_writer": _chunk_writer(tmp_path),
            "run_dir": tmp_path,
        }
    )
    for key in ("searches", "operations"):
        files = [result.payload[f"case_{case}"][key].get("chunk_files") for case in (first, second)]
        assert files[0] and files[1], key
        assert {name.lower() for name in files[0]}.isdisjoint(name.lower() for name in files[1]), (key, files)

    snapshot = build_normalized_snapshot(
        tenant_name="acme", run_id="run-1", collector_payloads={"ediscovery": result.payload}, run_dir=tmp_path
    )
    searches = sorted((row["case_id"], row["id"]) for row in snapshot["ediscovery_searches"]["records"])
    assert searches == sorted([(first, "s1"), (second, "s2")])


def test_a_search_in_both_the_retired_search_list_and_a_graph_case_is_one_record() -> None:
    """Review of the fix above: a mixed bundle must not give one search two records with the same key."""
    from azure_tenant_audit.normalize import build_normalized_snapshot

    payload = {
        "caseOverview": {"value": [{"id": "c1", "name": "Board matter"}]},
        "searchList": {"value": [{"id": "s1", "name": "Mailboxes"}]},
        "cases": {"value": [{"id": "c1", "displayName": "Board matter"}]},
        "case_c1": {"searches": {"value": [{"id": "s1", "displayName": "Mailboxes"}]}, "operations": {"value": []}},
    }
    snapshot = build_normalized_snapshot(tenant_name="acme", run_id="run-1", collector_payloads={"ediscovery": payload})

    records = snapshot["ediscovery_searches"]["records"]
    assert [row["key"] for row in records] == ["ediscovery_search:s1"]
    assert records[0]["case_id"] == "c1"  # the Graph read names the case the retired list left out


@pytest.mark.parametrize(
    ("graph_fields", "expected_status"),
    [({}, "completed"), ({"status": None}, "completed"), ({"status": ""}, "completed"), ({"status": "running"}, "running")],
    ids=["missing", "null", "empty", "populated"],
)
def test_a_mixed_search_keeps_legacy_status_when_graph_has_no_value(graph_fields, expected_status) -> None:
    from azure_tenant_audit.normalize import build_normalized_snapshot

    payload = {
        "searchList": {"value": [{"id": "s1", "status": "completed"}]},
        "cases": {"value": [{"id": "c1"}]},
        "case_c1": {"searches": {"value": [{"id": "s1", **graph_fields}]}},
    }
    snapshot = build_normalized_snapshot(tenant_name="acme", run_id="run-1", collector_payloads={"ediscovery": payload})

    (search,) = snapshot["ediscovery_searches"]["records"]
    assert search.get("status") == expected_status
    assert search["case_id"] == "c1"


def test_a_search_in_a_shared_historical_chunk_has_no_known_case(tmp_path) -> None:
    from azure_tenant_audit.normalize import build_normalized_snapshot
    from azure_tenant_audit.output import AuditWriter

    writer = AuditWriter(tmp_path, "acme", "historical")
    chunk = writer.write_chunk_records("ediscovery", "searches", 1, [{"id": "s2"}])
    shared_searches = {"chunk_files": [chunk.relative_to(writer.run_dir).as_posix()], "item_count": 1}
    payload = {
        "cases": {"value": [{"id": "c1"}, {"id": "c2"}]},
        "case_c1": {"searches": shared_searches},
        "case_c2": {"searches": shared_searches},
    }
    snapshot = build_normalized_snapshot(
        tenant_name="acme", run_id="historical", collector_payloads={"ediscovery": payload}, run_dir=writer.run_dir,
    )

    (search,) = snapshot["ediscovery_searches"]["records"]
    assert search["id"] == "s2"
    assert search.get("case_id") is None
    assert snapshot["snapshot"]["normalization_incomplete_sections"] == [
        "ediscovery.case_c1.searches", "ediscovery.case_c2.searches",
    ]


@pytest.mark.parametrize("old_chunk_key", ["searches", "case-c1-searches"])
def test_resume_drops_historical_chunks_when_case_searches_are_withheld(tmp_path, monkeypatch, old_chunk_key) -> None:
    import json

    from support import FAKE_CERTIFICATE_ARGS, use_fake_certificate

    from azure_tenant_audit import cli
    from azure_tenant_audit.graph import GRAPH_ROOT, GraphClient
    from azure_tenant_audit.output import AuditWriter

    writer = AuditWriter(tmp_path, "acme", "resume", tenant_id="constructed-tenant")
    run_dir = writer.run_dir
    cases = "/security/cases/ediscoveryCases"
    search_url = f"{GRAPH_ROOT}{cases}/c1/searches"
    legacy_chunk = writer.write_chunk_records(
        "ediscovery", old_chunk_key, 1, [{"id": "old-search"}], {"endpoint": search_url},
    )
    legacy_files = {
        legacy_chunk.relative_to(run_dir).as_posix(),
        legacy_chunk.with_suffix(".meta.json").relative_to(run_dir).as_posix(),
    }
    writer.write_raw("ediscovery", {
        "cases": {"value": [{"id": "c1"}]},
        "case_c1": {"searches": {
            "chunk_files": [legacy_chunk.relative_to(run_dir).as_posix()],
            "item_count": 1,
            "error_class": "graph_transient",
        }},
    })
    writer.write_checkpoint("ediscovery", {"status": "partial"})
    writer.write_bundle({"mode": "live", "collectors": ["ediscovery"]})

    def get_json(self, url, **kwargs):
        if url == f"{GRAPH_ROOT}{cases}":
            return {"value": [{"id": "c1"}]}
        if url == search_url:
            return {"value": [{"id": "retry-search"}], "@odata.nextLink": search_url}
        if url == f"{GRAPH_ROOT}{cases}/c1/operations":
            return {"value": [{"id": "retry-operation"}]}
        return {"value": []}

    use_fake_certificate(monkeypatch)
    monkeypatch.setattr(GraphClient, "get_json", get_json)
    args = cli.build_parser().parse_args([
        "--tenant-name", "acme", "--tenant-id", "constructed-tenant",
        "--client-id", "constructed-app", *FAKE_CERTIFICATE_ARGS,
        "--collectors", "ediscovery", "--resume-from", str(run_dir),
    ])
    assert cli.run_live(args) == 1

    raw = json.loads((run_dir / "raw" / "ediscovery.json").read_text(encoding="utf-8"))
    assert raw["case_c1"]["searches"]["error_class"] == "incomplete_evidence"
    manifest = json.loads((run_dir / "run-manifest.json").read_text(encoding="utf-8"))
    seal = json.loads((run_dir / "bundle-hashes.json").read_text(encoding="utf-8"))
    sealed_paths = {row["path"] for row in seal["artifacts"]}
    assert legacy_files.isdisjoint(manifest["artifacts"])
    assert legacy_files.isdisjoint(sealed_paths)
    assert not list((run_dir / "chunks" / "ediscovery").glob("*searches-*"))
    (operation_chunk,) = raw["case_c1"]["operations"]["chunk_files"]
    assert operation_chunk in sealed_paths
