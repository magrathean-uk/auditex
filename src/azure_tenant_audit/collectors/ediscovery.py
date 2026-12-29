from __future__ import annotations

import hashlib
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

from ..collection_gaps import fanout_gap_row
from ..data_minimisation import (
    minimise_ediscovery_cases,
    minimise_ediscovery_operations,
    minimise_ediscovery_searches,
    minimising_chunk_writer,
)
from ._endpoint_reads import input_rows
from ._retired_cli import RetiredOperation, retired_cli_operations
from .base import (
    Collector,
    CollectorResult,
    normalize_collection_limit,
    run_graph_endpoints,
)

# Cases whose searches and operations are read (two reads each); past it a fan-out gap row names the rest.
CASE_FANOUT_LIMIT = 50

# Shared, case-prefixed and hashed page names from the Graph case fan-out.
_CASE_CHUNK_NAME = re.compile(
    r"((?:case-[A-Za-z0-9_.-]+-)?(?:searches|operations)-[0-9]{5,})\.(?:jsonl|meta\.json)"
)


def _discard_unreferenced_case_chunks(
    run_dir: str | Path | None, chunk_writer: Any, retained: set[str]
) -> None:
    """A rerun replaces case searches and operations, including their stored pages."""
    discard = getattr(chunk_writer, "discard", None)
    if run_dir is None or discard is None:
        return
    directory = Path("chunks/ediscovery")
    stale = set()
    for path in (Path(run_dir) / directory).glob("*"):
        match = _CASE_CHUNK_NAME.fullmatch(path.name)
        if match:
            stale.add((directory / f"{match[1]}.jsonl").as_posix())
    discard(sorted(stale - retained))


class _CaseChunkWriter:
    """Chunk callback that names a case's chunk files after the case, so cases never share or overwrite a file.

    The readable part keeps only file-safe characters and is lower-cased; a hash of the exact case id
    follows it, so ids that sanitise alike (``c:a`` and ``c_a``) or differ only in case stay apart.

    Every other attribute, notably ``discard`` for withheld evidence, is the wrapped writer's own.
    """

    def __init__(self, chunk_writer: Any, case_id: str) -> None:
        self._chunk_writer = chunk_writer
        readable = re.sub(r"[^a-z0-9_.-]", "_", case_id.lower())[:64]
        digest = hashlib.sha256(case_id.encode("utf-8")).hexdigest()[:12]
        self._prefix = f"case-{readable}-{digest}"

    def __call__(self, collector: Any, key: Any, page_number: Any, rows: Any, meta: Any = None) -> Any:
        return self._chunk_writer(collector, f"{self._prefix}-{key}", page_number, rows, meta)

    def __getattr__(self, name: str) -> Any:
        if name.startswith("_"):
            raise AttributeError(name)
        return getattr(self._chunk_writer, name)


class EDiscoveryCollector(Collector):
    name = "ediscovery"
    description = "eDiscovery case inventory, with each case's searches and operations, through Microsoft Graph."
    required_permissions = [
        "eDiscovery.Read.All",
    ]
    # Listings that only the CLI for Microsoft 365 read, which Auditex no longer runs.
    operations = (
        RetiredOperation("caseOverview", "inventory"),
        RetiredOperation("searchList", "inventory"),
        RetiredOperation("exportJobs", "export", export=True),
        RetiredOperation("reviewSets", "export", export=True),
        RetiredOperation("holdList", "inventory"),
    )

    def run(self, context: dict[str, Any]) -> CollectorResult:
        graph_client = context["client"]
        log_event: Callable[[str, str, dict[str, Any] | None], None] | None = context.get(
            "audit_logger"
        )
        top = context.get("top")
        page_size = context.get("page_size")
        plane = str(context.get("plane", "inventory")).lower()
        payload: dict[str, Any] = {}
        coverage: list[dict[str, Any]] = []
        total = 0
        chunk_writer = context.get("chunk_writer")
        run_dir = context.get("run_dir")

        base_queries = {
            "cases": {"endpoint": "/security/cases/ediscoveryCases", "params": {}},
        }
        base_payload, base_coverage = run_graph_endpoints(
            self.name,
            graph_client,
            base_queries,
            top=top,
            page_size=page_size,
            chunk_writer=minimising_chunk_writer(chunk_writer, "cases", minimise_ediscovery_cases),
            log_event=log_event,
        )
        base_payload["cases"] = minimise_ediscovery_cases(base_payload["cases"])
        coverage.extend(base_coverage)
        payload.update(base_payload)
        total += sum(row.get("item_count", 0) for row in base_coverage if row.get("type") == "graph")

        operator_limit = normalize_collection_limit(top, default=None)
        # Each case's searches and operations get half the operator's limit; no limit means none.
        case_top = None if operator_limit is None else max(1, operator_limit // 2)
        # A streamed case list keeps only a 20-row inline sample; read every case from its chunk files.
        cases, case_issues, _failed, _cut = input_rows(base_payload.get("cases"), run_dir)
        case_ids = list(dict.fromkeys(case["id"] for case in cases if isinstance(case.get("id"), str) and case["id"]))
        if case_issues:
            coverage.append(
                {
                    "collector": self.name,
                    "type": "derived",
                    "name": "casesFanout",
                    "status": "partial",
                    "item_count": 0,
                    "error_class": "incomplete_evidence",
                    "error": "eDiscovery cases: the case list could not be read back, so no case was expanded.",
                    "input_issues": case_issues,
                }
            )
            case_ids = []
        elif len(case_ids) > CASE_FANOUT_LIMIT:
            coverage.append(
                fanout_gap_row(
                    self.name, "casesFanout", total=len(case_ids), expanded=CASE_FANOUT_LIMIT,
                    limit=CASE_FANOUT_LIMIT, scope="eDiscovery cases",
                )
            )
            case_ids = case_ids[:CASE_FANOUT_LIMIT]
        retained_case_chunks: set[str] = set()
        if case_ids:
            for case_id in case_ids:
                case_writer = _CaseChunkWriter(chunk_writer, case_id) if chunk_writer else None
                case_writer = minimising_chunk_writer(case_writer, "searches", minimise_ediscovery_searches)
                case_writer = minimising_chunk_writer(case_writer, "operations", minimise_ediscovery_operations)
                case_payload, case_coverage = run_graph_endpoints(
                    self.name,
                    graph_client,
                    {
                        "searches": {
                            "endpoint": f"/security/cases/ediscoveryCases/{case_id}/searches",
                            "params": {},
                        },
                        "operations": {
                            "endpoint": f"/security/cases/ediscoveryCases/{case_id}/operations",
                            "params": {},
                            "query_page_minimum": None,
                        },
                    },
                    top=case_top,
                    page_size=page_size,
                    chunk_writer=case_writer,
                    log_event=log_event,
                )
                section = f"case_{case_id}"
                payload[section] = {
                    "searches": minimise_ediscovery_searches(case_payload.get("searches", {})),
                    "operations": minimise_ediscovery_operations(case_payload.get("operations", {})),
                }
                for endpoint in payload[section].values():
                    retained_case_chunks.update(endpoint.get("chunk_files", []))
                coverage.extend(case_coverage)
                total += sum(row.get("item_count", 0) for row in case_coverage if row.get("type") == "graph")

        _discard_unreferenced_case_chunks(run_dir, chunk_writer, retained_case_chunks)

        retired_payload, retired_coverage = retired_cli_operations(
            self.name, self.operations, plane=plane, checkpoint_state=context.get("operation_checkpoint_state")
        )
        payload.update(retired_payload)
        coverage.extend(retired_coverage)
        total += sum(row["item_count"] for row in retired_coverage)
        partial = any(row.get("status") not in {"ok", "skipped"} for row in coverage)
        return CollectorResult(
            name=self.name,
            status="partial" if partial else "ok",
            payload=payload,
            item_count=total,
            message="eDiscovery collector partially completed" if partial else "",
            coverage=coverage,
        )
