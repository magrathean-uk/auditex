from __future__ import annotations

import json
import logging
from collections import defaultdict
from pathlib import Path
from typing import Any

from .collection_gaps import collector_gap_reason
from .profiles import get_profile

LOG = logging.getLogger(__name__)


class PermissionHintsError(ValueError):
    """An explicit --permission-hints file that cannot be used. A ValueError, so run callers exit 2."""


class PermissionHintsNotFoundError(FileNotFoundError, PermissionHintsError):
    """An explicit --permission-hints path that does not exist."""


_DEFAULT_PERMISSION_HINTS = "configs/collector-permissions.json"


def load_permission_hints(path: Path) -> dict[str, dict[str, Any]]:
    from .guarded_io import UnsafeRunFileError
    from .resources import read_selected_resource

    raw: Any = None
    try:
        payload = json.loads(read_selected_resource(path, default=_DEFAULT_PERMISSION_HINTS, field="permission-hints"))
        raw = payload.get("collector_permissions") if isinstance(payload, dict) else None
        reason = None if isinstance(raw, dict) else 'it holds no "collector_permissions" object'
        if reason is None and not all(isinstance(value, dict) for value in raw.values()):
            reason = 'an entry of "collector_permissions" is not an object'
    except UnsafeRunFileError:
        raise
    except FileNotFoundError:
        if str(path) != _DEFAULT_PERMISSION_HINTS:
            # An explicit path the operator typed must exist: a silent {} would drop role hints and tool requirements.
            raise PermissionHintsNotFoundError(f"The --permission-hints file was not found: {path}") from None
        return {}
    except json.JSONDecodeError as exc:
        reason = f"it is not valid JSON ({exc.msg}, line {exc.lineno} column {exc.colno})"
    except UnicodeDecodeError:
        reason = "it is not UTF-8 text"
    except OSError as exc:
        reason = f"it could not be read ({exc.strerror or type(exc).__name__})"
    if reason is not None:
        # The same for a file that is there but damaged: read as empty, it would lose the hints without a word.
        if str(path) != _DEFAULT_PERMISSION_HINTS:
            raise PermissionHintsError(f"The --permission-hints file cannot be used: {path}: {reason}")
        LOG.warning("The shipped permission hints cannot be used, so blockers name no roles or tools: %s", reason)
        return {}
    return {str(name): dict(value) for name, value in raw.items()}


def reader_roles(roles: Any) -> list[str]:
    """Only the reader roles in ``roles`` (a name ending in ``Reader``), deduplicated, in order.

    The reader app holds Global Reader and no other role. Any other role can write (Privileged Role Administrator can
    grant Global Administrator, Exchange role groups can change mail flow), so no plan or blocker suggests one, even
    when a custom permission-hint file names it.
    """
    kept: list[str] = []
    for role in roles or []:
        text = " ".join(str(role).split())
        if text.lower().endswith(" reader") and text not in kept:
            kept.append(text)
    return kept


def build_diagnostics(
    result_rows: list[dict[str, Any]],
    coverage_rows: list[dict[str, Any]],
    permission_hints: dict[str, dict[str, Any]],
    auditor_profile: str,
) -> list[dict[str, Any]]:
    failures: list[dict[str, Any]] = []
    by_collector = defaultdict(list)
    profile = get_profile(auditor_profile)
    for row in coverage_rows:
        collector_name = row.get("collector")
        if isinstance(collector_name, str):
            by_collector[collector_name].append(row)

    for row in result_rows:
        collector_name = row["name"]
        # A collector the preflight skipped as known blocked is a blocked collector with a cause, not a collector the
        # tenant cannot have the data for: it raises a blocker like any failure.
        preflight_blocked = row["status"] == "skipped" and row.get("error_class") == "preflight_blocked"
        if row["status"] in {"ok", "skipped"} and not preflight_blocked:
            continue
        escalation_permissions = [
            permission for permission in profile.app_escalation_permissions
            if permission != "Exchange.ManageAsApp" or collector_name == "exchange_policy"
        ]
        hints = permission_hints.get(collector_name, {})
        recommended_scopes = hints.get("graph_scopes", [])
        minimum_roles = hints.get("minimum_role_hints", [])
        command_tools = hints.get("command_tools", [])
        optional_commands = hints.get("optional_commands", [])
        notes = hints.get("notes")
        notes_detail = notes if isinstance(notes, str) else None
        issue_rows = by_collector.get(collector_name, [])
        if not issue_rows:
            failures.append(
                {
                    "collector": collector_name,
                    "status": "blocked" if preflight_blocked else row["status"],
                    "error": row.get("error"),
                    "error_class": (row.get("cause_error_class") or "preflight_blocked") if preflight_blocked else "unknown",
                    "evidence": {"message": row.get("message")},
                    "recommendations": {
                        "required_graph_scopes": sorted(set(recommended_scopes)),
                        "recommended_roles": sorted(reader_roles(minimum_roles)),
                        "command_tools": sorted(set(command_tools)),
                        "optional_commands": sorted(set(optional_commands)),
                        "notes": notes_detail,
                        "auditor_profile": auditor_profile,
                        "profile_role_hints": reader_roles(profile.delegated_role_hints),
                        "optional_app_escalation_permissions": list(escalation_permissions),
                    },
                }
            )
            continue

        for item in issue_rows:
            status = item.get("status")
            if status == "ok" or (status == "skipped" and item.get("section_scoped")):
                continue
            failure: dict[str, Any] = {
                "collector": collector_name,
                "item": item.get("name"),
                "status": status,
                "endpoint": item.get("endpoint"),
                "error_class": item.get("error_class"),
                "error": item.get("error"),
                "top": item.get("top"),
                "command_type": item.get("type"),
            }
            if item.get("doh_endpoint"):
                failure["doh_endpoint"] = item["doh_endpoint"]
            if item.get("type") == "command":
                failure["commands_required"] = optional_commands or [str(item.get("command"))] if item.get("command") else []
                failure["recommendations"] = {
                    "required_tools": sorted(set(command_tools)),
                    "optional_app_escalation_permissions": list(escalation_permissions),
                    "notes": notes_detail,
                    "auditor_profile": auditor_profile,
                    "profile_role_hints": reader_roles(profile.delegated_role_hints),
                }
            elif item.get("type") == "graph":
                failure["recommendations"] = {
                    "required_graph_scopes": sorted(set(recommended_scopes)),
                    "recommended_roles": sorted(reader_roles(minimum_roles)),
                    "notes": notes_detail,
                    "auditor_profile": auditor_profile,
                    "profile_role_hints": reader_roles(profile.delegated_role_hints),
                    "optional_app_escalation_permissions": list(escalation_permissions),
                }
            else:
                failure["recommendations"] = {"notes": notes_detail, "auditor_profile": auditor_profile}
            failures.append(failure)

    for failure in failures:
        reason = collector_gap_reason(str(failure.get("collector")), failure.get("error_class"),
                                     doh_endpoint=failure.get("doh_endpoint"))
        if reason:
            failure["customer_reason"] = reason
    return failures
