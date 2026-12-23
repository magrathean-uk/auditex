from __future__ import annotations

import hashlib
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

from ..adapters import get_adapter
from ..adapters.m365_cli import M365_CLI_NOT_USED
from ..collection_gaps import (
    SECTION_GAP_REASON_TEXT,
    SECTION_SCOPED,
    fanout_gap_row,
)
from ._endpoint_reads import input_rows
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
    description = "eDiscovery case/search/operation inventory and export metadata."
    required_permissions = [
        "eDiscovery.Read.All",
        "SecurityIncident.Read.All",
    ]
    command_collectors = [
        {
            "name": "caseOverview",
            "category": "inventory",
            "commands": [
                "m365 purview ediscovery case list --output json",
            ],
        },
        {
            "name": "searchList",
            "category": "inventory",
            "commands": [
                "m365 purview ediscovery search list --output json",
                "m365 purview ediscovery case search list --output json",
            ],
        },
        {
            "name": "exportJobs",
            "category": "export",
            "commands": [
                "m365 purview ediscoveryexport list --output json",
                "m365 purview ediscovery export list --output json",
            ],
            "plane": "export",
        },
        {
            "name": "reviewSets",
            "category": "export",
            "commands": [
                "m365 purview reviewset list --output json",
                "m365 purview ediscovery reviewset list --output json",
            ],
            "plane": "export",
        },
        {
            "name": "holdList",
            "category": "inventory",
            "commands": [
                "m365 purview hold list --output json",
                "m365 purview legal hold list --output json",
            ],
        },
    ]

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
        operation_checkpoint_state = context.get("operation_checkpoint_state") or {}
        write_export_checkpoint = context.get("write_export_checkpoint")
        write_export_records = context.get("write_export_records")
        write_export_summary = context.get("write_export_summary")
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
            chunk_writer=chunk_writer,
            log_event=log_event,
        )
        coverage.extend(base_coverage)
        payload.update(base_payload)
        total += sum(row.get("item_count", 0) for row in base_coverage if row.get("type") == "graph")

        operator_limit = normalize_collection_limit(top, default=None)
        # Each case's searches and operations get half the operator's limit; no limit means none.
        case_top = None if operator_limit is None else max(1, operator_limit // 2)
        # A streamed case list keeps only a 20-row inline sample; read every case from its chunk files.
        cases, case_issues, _failed, _cut = input_rows(base_payload.get("cases"), run_dir)
        case_ids = [case["id"] for case in cases if isinstance(case.get("id"), str) and case["id"]]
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
                    chunk_writer=_CaseChunkWriter(chunk_writer, case_id) if chunk_writer else None,
                    log_event=log_event,
                )
                section = f"case_{case_id}"
                payload[section] = {
                    "searches": case_payload.get("searches", {}),
                    "operations": case_payload.get("operations", {}),
                }
                for endpoint in payload[section].values():
                    retained_case_chunks.update(endpoint.get("chunk_files", []))
                coverage.extend(case_coverage)
                total += sum(row.get("item_count", 0) for row in case_coverage if row.get("type") == "graph")

        _discard_unreferenced_case_chunks(run_dir, chunk_writer, retained_case_chunks)

        for command in self.command_collectors:
            command_plane = str(command.get("plane", "inventory"))
            include_export = plane in {"full", "export"}
            if command_plane == "export" and not include_export:
                continue
            operation_name = str(command["name"])

            if command_plane == "export" and operation_checkpoint_state.get(operation_name, {}).get("status") == "ok":
                response = {
                    "operation": operation_name,
                    "source": "checkpoint",
                    "status": "ok",
                    "item_count": operation_checkpoint_state.get(operation_name, {}).get("item_count", 0),
                    "message": "Export operation skipped due to checkpoint resume.",
                    "checkpoint_state": operation_checkpoint_state.get(operation_name, {}),
                }
                payload[operation_name] = response
                coverage.append(
                    {
                        "collector": self.name,
                        "type": "command",
                        "category": command.get("category", "export"),
                        "name": operation_name,
                        "source": "checkpoint",
                        "command": operation_checkpoint_state.get(operation_name, {}).get("command"),
                        "command_variants": list(command["commands"]),
                        "status": "ok",
                        "item_count": response.get("item_count", 0),
                        "duration_ms": 0.0,
                        "error_class": None,
                        "error": None,
                        "plane": plane,
                        "checkpoint_resume": True,
                    }
                )
                total += response.get("item_count", 0)
                continue

            if command_plane == "export":
                response = self._run_command_variants(list(command["commands"]), command["name"], log_event)
                payload[operation_name] = response
                count = self._item_count(response)
                total += count
                if response.get("error") is None and write_export_records:
                    chunk_size = int(page_size or 100) if int(page_size or 100) > 0 else 100
                    total_chunks = max(1, (count + chunk_size - 1) // chunk_size) if count else 1
                    values = response.get("value")
                    if not isinstance(values, list):
                        values = []
                    for page_number in range(total_chunks):
                        start = page_number * chunk_size
                        end = start + chunk_size
                        page_records = values[start:end]
                        path = write_export_records(
                            "ediscovery",
                            operation_name,
                            page_number + 1,
                            page_records,
                            {
                                "operation": operation_name,
                                "command": response.get("command"),
                                "page_number": page_number + 1,
                                "source": "ediscovery",
                            },
                        ) if write_export_records else None
                        response.setdefault("chunk_files", []).append(path)
                    if write_export_summary:
                        write_export_summary(
                            "ediscovery",
                            operation_name,
                            {
                                "operation": operation_name,
                                "status": "ok",
                                "item_count": count,
                                "command": response.get("command"),
                                "command_variants": command.get("commands"),
                            },
                        )
                    if write_export_checkpoint:
                        write_export_checkpoint(
                            "ediscovery",
                            operation_name,
                            status="ok",
                            item_count=count,
                            message="Export operation completed",
                            extra={"summary_path": f"raw/ediscovery/{operation_name}/summary.json"},
                        )
                coverage.append(
                    {
                        "collector": self.name,
                        "type": "command",
                        "category": command.get("category", "export"),
                        "name": operation_name,
                        "source": response.get("source", "command"),
                        "command": response.get("command"),
                        # Every spelling this operation may run, so a fallback that ran is a declared call, not an outside one.
                        "command_variants": list(command["commands"]),
                        "status": "failed" if response.get("error") else "ok",
                        "item_count": count,
                        "duration_ms": response.get("duration_ms", 0.0),
                        "error_class": response.get("error_class"),
                        "error": response.get("error"),
                        "plane": plane,
                    }
                )
                continue

            response = self._run_command_variants(list(command["commands"]), command["name"], log_event)
            payload[command["name"]] = response
            count = self._item_count(response)
            total += count
            status = "failed" if response.get("error") else "ok"
            error_class = response.get("error_class") or ("command_error" if response.get("error") else None)
            coverage.append(
                {
                    "collector": self.name,
                    "type": "command",
                    "category": command.get("category", "inventory"),
                    "name": command["name"],
                    "source": response.get("source", "command"),
                    "command": response.get("command"),
                    "command_variants": list(command["commands"]),
                    "status": status,
                    "item_count": count,
                    "duration_ms": response.get("duration_ms", 0.0),
                    "error_class": error_class,
                    "error": response.get("error"),
                    "plane": plane,
                }
            )

        # The CLI for Microsoft 365 is no longer run (DEC-108 D2): its operations become named skips, as exchange
        # records them, not command_not_found failures that read as a missing local tool and make this partial.
        _mark_retired_cli_skips(payload, coverage)
        partial = any(row.get("status") not in {"ok", "skipped"} for row in coverage)
        return CollectorResult(
            name=self.name,
            status="partial" if partial else "ok",
            payload=payload,
            item_count=total,
            message="eDiscovery collector partially completed" if partial else "",
            coverage=coverage,
        )

    @staticmethod
    def _item_count(response: dict[str, Any]) -> int:
        value = response.get("value")
        return len(value) if isinstance(value, list) else 0

    def _run_command_variants(
        self,
        commands: list[str],
        operation: str,
        log_event: Callable[[str, str, dict[str, Any] | None], None] | None = None,
    ) -> dict[str, Any]:
        last_response: dict[str, Any] = {}
        for command in commands:
            response = self._run_command(command, log_event)
            response["command_variants"] = commands
            response["operation"] = operation
            response.setdefault("source", "command")
            if response.get("error") is None:
                return response
            if not self._should_fallback(response):
                return response
            last_response = response

        if not last_response:
            return {
                "error": "command_all_variants_failed",
                "error_class": "command_error",
                "operation": operation,
                "command_variants": commands,
                "source": "command",
            }
        return last_response

    @staticmethod
    def _should_fallback(response: dict[str, Any]) -> bool:
        if response.get("error") is None:
            return False
        return response.get("error_class") in {
            "command_not_found",
            "command_not_authenticated",
            "command_output_empty",
            "command_parse_error",
            "command_not_simulated",
        }

    def _run_command(
        self,
        command: str,
        log_event: Callable[[str, str, dict[str, Any] | None], None] | None = None,
    ) -> dict[str, Any]:
        adapter = get_adapter("m365_cli")
        response = adapter.run(command, log_event=log_event)
        response.setdefault("command", command)
        return response



def _mark_retired_cli_skips(payload: dict[str, Any], coverage: list[dict[str, Any]]) -> None:
    """Turn every command operation the retired CLI answered with m365_cli_not_used into a named skip."""
    for row in coverage:
        if row.get("type") != "command" or row.get("error") != M365_CLI_NOT_USED:
            continue
        name = str(row.get("name"))
        row.update(status="skipped", reason=M365_CLI_NOT_USED, item_count=0, error_class=None, error=None, **{SECTION_SCOPED: True})
        response = payload.get(name)
        if isinstance(response, dict):
            payload[name] = {
                "value": [],
                "status": "skipped",
                "reason": M365_CLI_NOT_USED,
                "operation": name,
                "command": response.get("command"),
                "command_variants": response.get("command_variants"),
                "source": response.get("source", "command"),
                # The section says itself that it was not read, so its empty list is never taken as an answer.
                "error": SECTION_GAP_REASON_TEXT[M365_CLI_NOT_USED],
                "error_class": M365_CLI_NOT_USED,
            }
