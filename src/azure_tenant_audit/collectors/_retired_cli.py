"""The operations of a collector that only the CLI for Microsoft 365 read: named skips, because it is no longer run."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from ..adapters.m365_cli import M365_CLI_NOT_USED
from ..collection_gaps import SECTION_GAP_REASON_TEXT, SECTION_SCOPED

# Collectors whose every operation is retired: they are kept by name and read nothing.
RETIRED_COLLECTORS = frozenset({"exchange", "purview"})


@dataclass(frozen=True)
class RetiredOperation:
    name: str
    category: str
    export: bool = False
    optional: bool = False


def retired_cli_operations(
    collector: str, operations: Sequence[RetiredOperation], *, plane: str, checkpoint_state: Mapping[str, Any] | None
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """The payload sections and coverage rows of the retired operations.

    An export operation belongs to the export plane only. One that an older run completed keeps that answer on resume.
    """
    payload: dict[str, Any] = {}
    coverage: list[dict[str, Any]] = []
    for operation in operations:
        if operation.export and plane not in {"full", "export"}:
            continue
        name = operation.name
        row: dict[str, Any] = {
            "collector": collector,
            "type": "command",
            "category": operation.category,
            "name": name,
            "source": "command",
            "command": None,
            "command_variants": [],
            "status": "skipped",
            "item_count": 0,
            "duration_ms": 0.0,
            "error_class": None,
            "error": None,
            "plane": plane,
        }
        checkpoint = (checkpoint_state or {}).get(name) or {}
        if operation.export and checkpoint.get("status") == "ok":
            count = checkpoint.get("item_count") or 0
            payload[name] = {
                "operation": name,
                "source": "checkpoint",
                "status": "ok",
                "item_count": count,
                "message": "Export operation skipped due to checkpoint resume.",
                "checkpoint_state": checkpoint,
                "value": [],
            }
            row.update(
                source="checkpoint", status="ok", item_count=count, command=checkpoint.get("command"), checkpoint_resume=True
            )
        else:
            payload[name] = {
                "value": [],
                "status": "skipped",
                "reason": M365_CLI_NOT_USED,
                "operation": name,
                "command": None,
                "command_variants": [],
                "source": "command",
                # The section says itself that it was not read, so its empty list is never taken as an answer.
                "error": SECTION_GAP_REASON_TEXT[M365_CLI_NOT_USED],
                "error_class": M365_CLI_NOT_USED,
            }
            row.update({"reason": M365_CLI_NOT_USED, "optional": operation.optional, SECTION_SCOPED: True})
        coverage.append(row)
    return payload, coverage
