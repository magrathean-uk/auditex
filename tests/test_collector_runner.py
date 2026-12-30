from __future__ import annotations

import errno
import os
from typing import Any

import pytest

from azure_tenant_audit.collector_runner import (
    CollectorRunContext,
    CollectorRunHooks,
    CollectorRunner,
)
from azure_tenant_audit.collectors.base import CollectorResult
from azure_tenant_audit.run import collector_execution_order


class _FakeWriter:
    def __init__(self) -> None:
        self.events: list[tuple[str, str, dict[str, Any] | None]] = []
        self.raw: list[tuple[str, dict[str, Any]]] = []
        self.coverage: list[list[dict[str, Any]]] = []
        self.checkpoints: list[tuple[str, dict[str, Any]]] = []

    def log_event(self, event: str, message: str, details: dict[str, Any] | None = None) -> None:
        self.events.append((event, message, details))

    def write_raw(self, name: str, payload: dict[str, Any]) -> str:
        self.raw.append((name, payload))
        return f"raw/{name}.json"

    def write_index_records(self, records: list[dict[str, Any]]) -> None:
        self.coverage.append(records)

    def write_checkpoint(self, collector_name: str, payload: dict[str, Any]) -> str:
        self.checkpoints.append((collector_name, payload))
        return "checkpoints/checkpoint-state.json"


class _SuccessfulCollector:
    name = "identity"

    def run(self, context: dict[str, Any]) -> CollectorResult:
        assert context["client"] == "graph"
        assert context["top"] == 5
        assert context["page_size"] == 2
        assert context["plane"] == "inventory"
        assert context["since"] == "2026-04-01T00:00:00Z"
        assert context["collector_checkpoint_state"] == {"status": "partial"}
        assert context["operation_checkpoint_state"] == {"export": {"status": "ok"}}
        context["audit_logger"]("collector.custom", "custom event", {"collector": "identity"})
        return CollectorResult(
            name="identity",
            status="ok",
            item_count=1,
            message="ok",
            payload={"users": [{"id": "1"}]},
            coverage=[
                {
                    "collector": "identity",
                    "type": "graph",
                    "name": "users",
                    "status": "ok",
                    "item_count": 1,
                }
            ],
        )


class _CrashingCollector:
    name = "security"

    def run(self, _context: dict[str, Any]) -> CollectorResult:
        raise RuntimeError("boom")


def test_runner_preserves_teams_skips_as_non_failing_coverage(monkeypatch):
    from azure_tenant_audit.collectors.teams_policy import TeamsPolicyCollector
    from azure_tenant_audit.diagnostics import build_diagnostics
    from azure_tenant_audit.probe import _capability_row_from_coverage

    def forbidden_adapter(name):
        raise AssertionError(f"Unexpected Teams adapter: {name}")
    monkeypatch.setattr("azure_tenant_audit.collectors.teams_policy.get_adapter", forbidden_adapter)
    writer = _FakeWriter()
    output = CollectorRunner(writer).run(TeamsPolicyCollector(), CollectorRunContext(client=None, top=None))
    assert not output.crashed and output.result_row["status"] == "ok"
    assert len(writer.coverage[0]) == 8
    assert all(row["status"] == "skipped" for row in writer.coverage[0])
    assert writer.checkpoints[0][1]["status"] == "ok"
    assert build_diagnostics([output.result_row], output.coverage_rows, {}, "app-readonly-full") == []
    # Probes still advertise unavailable capability, with the accurate reason,
    # rather than claiming support or creating a runtime failure diagnostic.
    probe_rows = [_capability_row_from_coverage("teams_policy", "app", row) for row in output.coverage_rows]
    assert all(row["status"] == "partial" and "certificate token" in row["message"] for row in probe_rows)


def test_runner_calls_legacy_collector_and_writes_result_surfaces() -> None:
    writer = _FakeWriter()
    runner = CollectorRunner(writer)

    run = runner.run(
        _SuccessfulCollector(),
        CollectorRunContext(
            client="graph",
            top=5,
            page_size=2,
            plane="inventory",
            since="2026-04-01T00:00:00Z",
            collector_checkpoint_state={"status": "partial"},
            operation_checkpoint_state={"export": {"status": "ok"}},
            hooks=CollectorRunHooks(audit_logger=writer.log_event),
        ),
    )

    assert run.crashed is False
    assert run.result.status == "ok"
    assert run.coverage_rows[0]["name"] == "users"
    assert writer.raw == [("identity", {"users": [{"id": "1"}]})]
    assert writer.coverage == [[run.coverage_rows[0]]]
    assert writer.checkpoints == [
        (
            "identity",
            {
                "name": "identity",
                "status": "ok",
                "item_count": 1,
                "message": "ok",
                "error": None,
                "coverage_rows": 1,
                "since": "2026-04-01T00:00:00Z",
                "until": None,
            },
        )
    ]
    assert [event[0] for event in writer.events] == [
        "collector.started",
        "collector.custom",
        "collector.finished",
    ]


def test_runner_turns_collector_crash_into_checkpoint_row() -> None:
    writer = _FakeWriter()
    runner = CollectorRunner(writer)

    run = runner.run(_CrashingCollector(), CollectorRunContext(client="graph", top=1))

    assert run.crashed is True
    assert run.result.status == "failed"
    assert run.result.error == "boom"
    assert run.result_row == {
        "name": "security",
        "status": "failed",
        "item_count": 0,
        "message": "collector crashed",
        "error": "boom",
        "coverage_rows": 0,
    }
    assert writer.raw == []
    assert writer.coverage == []
    assert writer.checkpoints == [("security", {**run.result_row, "since": None, "until": None})]
    assert [event[0] for event in writer.events] == ["collector.started", "collector.failed"]


def test_restart_can_judge_the_window_from_the_first_checkpoint(tmp_path) -> None:
    import json

    from azure_tenant_audit.cli import _window_changed

    checkpoint = tmp_path / "first-checkpoint.json"

    class Finished:
        name = "defender"

        def run(self, context):
            return CollectorResult(name=self.name, status="ok", payload={}, item_count=0, message="ok", coverage=[])

    class InterruptedWriter(_FakeWriter):
        def write_checkpoint(self, collector_name, payload):
            checkpoint.write_text(json.dumps(payload), encoding="utf-8")
            raise InterruptedError("stop after the first checkpoint")

    since, until = "2026-04-01T00:00:00Z", "2026-04-02T00:00:00Z"
    with pytest.raises(InterruptedError, match="first checkpoint"):
        CollectorRunner(InterruptedWriter()).run(Finished(), CollectorRunContext(client=None, top=None, since=since, until=until))

    state = json.loads(checkpoint.read_text(encoding="utf-8"))
    assert state["status"] == "ok"
    assert not _window_changed(state, since, until)
    assert _window_changed(state, since, None)
    assert _window_changed(state, None, None)


@pytest.mark.parametrize('selected,expected', [
    (['dns_posture', 'identity', 'exchange_policy', 'security'],
     ['identity', 'exchange_policy', 'dns_posture', 'security']),
    (['exchange_policy', 'identity', 'dns_posture'], ['exchange_policy', 'identity', 'dns_posture']),
    (['dns_posture', 'identity'], ['dns_posture', 'identity']),
    (['exchange_policy'], ['exchange_policy']),
    ([], []),
])
def test_dns_execution_dependency_never_adds_collectors_or_mutates_selection(selected, expected):
    original = list(selected)
    assert collector_execution_order(selected) == expected
    assert selected == original


def test_optional_collector_crashes_keep_raw_and_coverage_gaps():
    for name in ("exchange_policy", "dns_posture"):
        writer = _FakeWriter()
        output = CollectorRunner(writer).run(_CrashingCollector(), {}, name=name)
        assert output.crashed and output.result.status == "failed"
        assert output.coverage_rows[0]["collector"] == name
        assert output.coverage_rows[0]["status"] == "failed"
        assert "Not assessed:" in output.result_row["message"]
        assert writer.raw[0][1]["error_class"] == "unknown"
        assert writer.coverage and writer.checkpoints


def test_optional_crash_diagnostics_are_redacted_on_every_surface():
    import json

    class Crash:
        def run(self, context):
            raise RuntimeError("client_secret=constructed-secret operator@example.com")

    writer = _FakeWriter()
    output = CollectorRunner(writer).run(Crash(), {"audit_logger": writer.log_event}, name="exchange_policy")
    text = json.dumps([writer.raw, writer.coverage, writer.checkpoints, writer.events, output.result_row])
    assert "constructed-secret" not in text and "operator@" not in text
    assert "redacted" in text


@pytest.mark.parametrize(("code", "message"), [
    (errno.ENOSPC, "the disk is full"), (errno.EROFS, "the disk is read-only"), (errno.EIO, "read or write error"),
    (errno.EMFILE, "too many files are open"),
])
@pytest.mark.parametrize("step", ["open", "write"])
def test_a_full_or_failing_disk_stops_the_run_and_is_named(tmp_path, monkeypatch, capsys, code, message, step):
    """A chunk that cannot be written is no answer of the tenant: it is never recorded as a failed read."""
    from azure_tenant_audit import output
    from azure_tenant_audit.cli_guard import guarded_cli
    from azure_tenant_audit.collector_runner import AuditWriterCollectorAdapter
    from azure_tenant_audit.collectors.base import run_graph_endpoints

    class Client:
        def iter_pages(self, path, params=None):  # noqa: ARG002
            yield {"value": [{"id": "u1"}]}

    class Collector:
        name = "identity"

        def run(self, context):
            payload, coverage = run_graph_endpoints(
                "identity", context["client"], {"users": {"endpoint": "/users", "params": {}}}, top=None,
                chunk_writer=context["chunk_writer"])
            return CollectorResult(name="identity", status="ok", payload=payload, item_count=0, coverage=coverage)

    writer = output.AuditWriter(tmp_path, "acme", "disk")
    adapter = AuditWriterCollectorAdapter(writer)
    open_file = os.open

    def failing_open(path, *args, **kwargs):
        if str(path).startswith("users-"):
            raise OSError(code, "injected")
        return open_file(path, *args, **kwargs)

    def failing_text(*_, **__):
        raise OSError(code, "injected")

    if step == "open":
        monkeypatch.setattr(os, "open", failing_open)
    else:
        monkeypatch.setattr(output, "minimise_user_text", failing_text)

    result = guarded_cli(lambda: CollectorRunner(adapter).run(
        Collector(), CollectorRunContext(client=Client(), top=None, hooks=adapter.hooks())))()

    assert result == 2
    assert message in capsys.readouterr().err
    assert writer.coverage == [] and writer.load_collector_checkpoint_state() == {}
