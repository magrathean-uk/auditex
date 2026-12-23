from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol, TypedDict

from .collection_gaps import NON_FATAL_COLLECTORS, collector_gap_reason
from .collectors.base import CollectorResult
from .dns_lookup import DNS_POSTURE_COLLECTORS, safe_resolver_diagnostic
from .guarded_io import OutputStorageError

AuditLogger = Callable[[str, str, dict[str, Any] | None], None]
ChunkWriter = Callable[[str, str, int, list[dict[str, Any]], dict[str, Any] | None], str | None]
ExportRecordsWriter = Callable[[str, str, int, list[dict[str, Any]], dict[str, Any] | None], str | None]
ExportSummaryWriter = Callable[[str, str, dict[str, Any]], str | None]
ExportCheckpointWriter = Callable[..., Any]


class CoverageRow(TypedDict, total=False):
    collector: str
    type: str
    name: str
    endpoint: str
    status: str
    item_count: int
    duration_ms: float
    error_class: str | None
    error: str | None
    doh_endpoint: str


class ResultRow(TypedDict, total=False):
    name: str
    status: str
    item_count: int
    message: str
    error: str | None
    coverage_rows: int
    error_class: str | None


class CollectorLike(Protocol):
    name: str

    def run(self, context: dict[str, Any]) -> CollectorResult: ...


class CollectorRunWriter(Protocol):
    def log_event(self, event: str, message: str, details: dict[str, Any] | None = None) -> None: ...

    def write_raw(self, name: str, payload: dict[str, Any]) -> Any: ...

    def write_index_records(self, records: list[dict[str, Any]]) -> Any: ...

    def write_checkpoint(self, collector_name: str, payload: dict[str, Any]) -> Any: ...


@dataclass(frozen=True)
class CollectorRunHooks:
    write_export_checkpoint: ExportCheckpointWriter | None = None
    write_export_records: ExportRecordsWriter | None = None
    write_export_summary: ExportSummaryWriter | None = None
    chunk_writer: ChunkWriter | None = None
    audit_logger: AuditLogger | None = None
    run_dir: str | Path | None = None


@dataclass(frozen=True)
class CollectorRunContext:
    client: Any
    top: int | None
    page_size: int | None = None
    plane: str = "inventory"
    since: str | None = None
    until: str | None = None
    collector_checkpoint_state: Mapping[str, Any] = field(default_factory=dict)
    operation_checkpoint_state: Mapping[str, Any] = field(default_factory=dict)
    hooks: CollectorRunHooks = field(default_factory=CollectorRunHooks)
    extra: Mapping[str, Any] = field(default_factory=dict)

    def to_legacy_dict(self) -> dict[str, Any]:
        context = {
            "client": self.client,
            "top": self.top,
            "page_size": self.page_size,
            "plane": self.plane,
            "since": self.since,
            "until": self.until,
            "collector_checkpoint_state": dict(self.collector_checkpoint_state),
            "operation_checkpoint_state": dict(self.operation_checkpoint_state),
            "write_export_checkpoint": self.hooks.write_export_checkpoint,
            "write_export_records": self.hooks.write_export_records,
            "write_export_summary": self.hooks.write_export_summary,
            "chunk_writer": self.hooks.chunk_writer,
            "audit_logger": self.hooks.audit_logger,
            "run_dir": self.hooks.run_dir,
        }
        context.update(self.extra)
        return context


@dataclass(frozen=True)
class CollectorRunOptions:
    write_raw: bool = True
    write_coverage: bool = True
    write_checkpoint: bool = True


@dataclass(frozen=True)
class CollectorRunOutput:
    result: CollectorResult
    result_row: ResultRow
    coverage_rows: list[dict[str, Any]]
    crashed: bool = False
    # When the oldest item taken over from an interrupted session was read (see ``CollectorProgress``).
    kept_since: str | None = None


class CollectorProgress:
    """The finished items of a collector that reads the tenant one item (a mailbox, say) at a time.

    Each item is stored as soon as it is read, so a session that was stopped is continued after its last finished item.
    ``basis`` is what the item was judged with; an item stored under another basis is read again.
    """

    def __init__(self, writer: Any, collector: str) -> None:
        self._writer = writer
        self._collector = collector
        self._stored: dict[str, dict[str, Any]] = writer.load_collector_progress(collector)
        # The stored items that this session neither took over nor read again.
        self.unused = set(self._stored)
        self.kept_count = 0
        self.kept_since: str | None = None

    @staticmethod
    def _digest(basis: Any) -> str:
        return hashlib.sha256(json.dumps(basis, sort_keys=True, default=str).encode("utf-8")).hexdigest()

    def get(self, key: str, basis: Any) -> dict[str, Any] | None:
        row = self._stored.get(key)
        if row is None or row.get("basis") != self._digest(basis):
            return None
        self.unused.discard(key)
        self.kept_count += 1
        self.kept_since = min(self.kept_since or row["ts_utc"], row["ts_utc"])
        return row["result"]

    def save(self, key: str, basis: Any, result: dict[str, Any]) -> None:
        self.unused.discard(key)
        self._writer.append_collector_progress(self._collector, key, self._digest(basis), result)


class _ChunkRecordWriter:
    """Callable chunk hook with rollback for an endpoint whose evidence is withheld."""

    def __init__(self, writer: Any) -> None:
        self.writer = writer

    def __call__(
        self, collector: str, endpoint: str, page_number: int,
        records: list[dict[str, Any]], metadata: dict[str, Any] | None = None,
    ) -> str:
        path = self.writer.write_chunk_records(collector, endpoint, page_number, records, metadata)
        run_dir = getattr(self.writer, "run_dir", None)
        return str(path.relative_to(run_dir)) if run_dir is not None and hasattr(path, "relative_to") else str(path)

    def discard(self, chunk_files: list[str]) -> None:
        discard = getattr(self.writer, "discard_chunk_records", None)
        if discard is not None:
            discard(chunk_files)


class AuditWriterCollectorAdapter:
    def __init__(self, writer: Any) -> None:
        self.writer = writer

    def log_event(self, event: str, message: str, details: dict[str, Any] | None = None) -> None:
        self.writer.log_event(event, message, details)

    def write_raw(self, name: str, payload: dict[str, Any]) -> Any:
        return self.writer.write_raw(name, payload)

    def valid_text(self, value: Any) -> Any:
        clean = getattr(self.writer, "valid_text", None)
        return clean(value) if clean is not None else value

    def write_index_records(self, records: list[dict[str, Any]]) -> Any:
        return self.writer.write_index_records(records)

    def write_checkpoint(self, collector_name: str, payload: dict[str, Any]) -> Any:
        return self.writer.write_checkpoint(collector_name, payload)

    def progress(self, collector_name: str) -> CollectorProgress | None:
        return CollectorProgress(self.writer, collector_name) if hasattr(self.writer, "load_collector_progress") else None

    def clear_progress(self, collector_name: str) -> None:
        self.writer.clear_collector_progress(collector_name)

    def keep_progress(self, collector_name: str) -> None:
        self.writer.keep_collector_progress(collector_name)

    def hooks(self) -> CollectorRunHooks:
        return CollectorRunHooks(
            write_export_checkpoint=getattr(self.writer, "write_export_checkpoint", None),
            write_export_records=self._write_export_records if hasattr(self.writer, "write_export_records") else None,
            write_export_summary=self._write_export_summary if hasattr(self.writer, "write_export_summary") else None,
            chunk_writer=_ChunkRecordWriter(self.writer) if hasattr(self.writer, "write_chunk_records") else None,
            audit_logger=self.log_event,
            run_dir=getattr(self.writer, "run_dir", None),
        )

    def _relative(self, path: Any) -> str:
        run_dir = getattr(self.writer, "run_dir", None)
        if run_dir is not None and hasattr(path, "relative_to"):
            return str(path.relative_to(run_dir))
        return str(path)

    def _write_export_records(
        self,
        collector: str,
        operation: str,
        page_number: int,
        records: list[dict[str, Any]],
        metadata: dict[str, Any] | None = None,
    ) -> str:
        return self._relative(self.writer.write_export_records(collector, operation, page_number, records, metadata))

    def _write_export_summary(self, collector: str, operation: str, payload: dict[str, Any]) -> str:
        return self._relative(self.writer.write_export_summary(collector, operation, payload))


class CollectorRunner:
    def __init__(self, writer: CollectorRunWriter | None = None) -> None:
        self.writer = writer

    def run(
        self,
        collector: CollectorLike,
        context: CollectorRunContext | Mapping[str, Any],
        *,
        name: str | None = None,
        options: CollectorRunOptions | None = None,
    ) -> CollectorRunOutput:
        options = options or CollectorRunOptions()
        collector_name = name or getattr(collector, "name", collector.__class__.__name__)
        legacy_context = self._legacy_context(context)
        self._log(legacy_context, "collector.started", "Collector started", {"collector": collector_name})
        # A probe or a staged re-run writes no checkpoint, so it has nothing to continue.
        open_progress = getattr(self.writer, "progress", None) if options.write_checkpoint else None
        progress: CollectorProgress | None = open_progress(collector_name) if open_progress is not None else None
        legacy_context["progress"] = progress

        try:
            result = collector.run(legacy_context)
        except OutputStorageError:
            # The run folder cannot be written: the run stops here and can be resumed.
            raise
        except Exception as exc:  # noqa: BLE001
            from .secret_hygiene import redact_output

            # An exception message can quote tenant text: a lone surrogate becomes U+FFFD once, here, before the log,
            # the result row, the checkpoint and the coverage row repeat it.
            detail = safe_resolver_diagnostic(exc) if collector_name in DNS_POSTURE_COLLECTORS else exc
            error = self._valid_text(redact_output(detail))
            self._log(
                legacy_context,
                "collector.failed",
                "Collector crashed",
                {"collector": collector_name, "error": error},
            )
            row: ResultRow = {
                "name": collector_name,
                "status": "failed",
                "item_count": 0,
                "message": "collector crashed",
                "error": error,
                "coverage_rows": 0,
            }
            coverage = []
            payload = {}
            if collector_name in NON_FATAL_COLLECTORS:
                reason = collector_gap_reason(collector_name, "unknown")
                row["message"] = reason
                row["error_class"] = "unknown"
                row["coverage_rows"] = 1
                payload = {"error": error, "error_class": "unknown"}
                coverage = [{
                    "collector": collector_name, "type": "derived", "name": "collector",
                    "status": "failed", "item_count": 0, "error_class": "unknown", "error": error,
                    "customer_reason": reason,
                }]
                if options.write_coverage:
                    self._write_coverage(coverage)
                if options.write_raw:
                    self._write_raw(collector_name, payload)
            if options.write_checkpoint:
                self._write_checkpoint(collector_name, row)
            return CollectorRunOutput(
                result=CollectorResult(
                    name=collector_name,
                    status="failed",
                    payload=payload,
                    item_count=0,
                    message=row["message"],
                    error=error,
                    coverage=coverage,
                ),
                result_row=row,
                coverage_rows=coverage,
                crashed=True,
            )

        # Tenant text enters the run here: a lone UTF-16 surrogate becomes U+FFFD before normalisation, the raw file,
        # the coverage rows, the result row and the checkpoint.
        result.payload = self._valid_text(result.payload)
        result.coverage = self._valid_text(result.coverage)
        result.message = self._valid_text(result.message)
        result.error = self._valid_text(result.error)
        coverage_rows = list(result.coverage or [])
        if options.write_coverage and coverage_rows:
            self._write_coverage(coverage_rows)
        if options.write_raw:
            self._write_raw(collector_name, result.payload)

        row = self._result_row(result, coverage_rows)
        self._log(
            legacy_context,
            "collector.finished",
            "Collector finished",
            {
                "collector": collector_name,
                "status": result.status,
                "item_count": result.item_count,
                "coverage_rows": len(coverage_rows),
                "error": result.error,
            },
        )
        if progress is not None and progress.kept_count:
            self._log(
                legacy_context,
                "collector.progress.kept",
                "Items an interrupted session had finished were not read again",
                {"collector": collector_name, "item_count": progress.kept_count, "read_since": progress.kept_since},
            )
        if progress is not None and progress.kept_since:
            # In the first checkpoint already: a session stopped right after it must not make kept items look new.
            row["collected_at"] = progress.kept_since
        if options.write_checkpoint:
            self._write_checkpoint(collector_name, row)
        if progress is not None:
            if progress.unused and result.status != "ok":
                # The user list, say, could not be read, so stored mailboxes were never asked for: the next resume needs them.
                self.writer.keep_progress(collector_name)
            else:
                self.writer.clear_progress(collector_name)  # the raw file holds every item now
        return CollectorRunOutput(
            result=result, result_row=row, coverage_rows=coverage_rows,
            kept_since=progress.kept_since if progress is not None else None,
        )

    @staticmethod
    def _legacy_context(context: CollectorRunContext | Mapping[str, Any]) -> dict[str, Any]:
        if isinstance(context, CollectorRunContext):
            return context.to_legacy_dict()
        return dict(context)

    @staticmethod
    def _result_row(result: CollectorResult, coverage_rows: list[dict[str, Any]]) -> ResultRow:
        row: ResultRow = {
            "name": result.name,
            "status": result.status,
            "item_count": result.item_count,
            "message": result.message or ("ok" if result.status == "ok" else "partial"),
            "error": result.error,
            "coverage_rows": len(coverage_rows),
        }
        if result.name in NON_FATAL_COLLECTORS and result.status != "ok":
            reasons = list(dict.fromkeys(
                collector_gap_reason(result.name, item.get("error_class"), doh_endpoint=item.get("doh_endpoint"))
                for item in coverage_rows if item.get("status") != "ok"
            ))
            row["message"] = " ".join(reason for reason in reasons if reason) or collector_gap_reason(result.name, "unknown")
        return row

    def _valid_text(self, value: Any) -> Any:
        clean = getattr(self.writer, "valid_text", None)
        return clean(value) if clean is not None else value

    def _log(
        self,
        context: Mapping[str, Any],
        event: str,
        message: str,
        details: dict[str, Any] | None = None,
    ) -> None:
        if self.writer is not None and hasattr(self.writer, "log_event"):
            self.writer.log_event(event, message, details)
            return
        audit_logger = context.get("audit_logger")
        if audit_logger:
            audit_logger(event, message, details)

    def _write_raw(self, name: str, payload: dict[str, Any]) -> None:
        if self.writer is not None and hasattr(self.writer, "write_raw"):
            self.writer.write_raw(name, payload)

    def _write_coverage(self, coverage_rows: list[dict[str, Any]]) -> None:
        if self.writer is not None and hasattr(self.writer, "write_index_records"):
            self.writer.write_index_records(coverage_rows)

    def _write_checkpoint(self, collector_name: str, row: ResultRow) -> None:
        if self.writer is not None and hasattr(self.writer, "write_checkpoint"):
            self.writer.write_checkpoint(collector_name, dict(row))
