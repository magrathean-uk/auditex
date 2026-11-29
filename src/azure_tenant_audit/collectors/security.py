from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from ..collection_gaps import REASON_OPERATOR_LIMIT
from ..graph import GraphClient
from .base import Collector, CollectorResult, record_truncation, run_graph_endpoints

# Most recent events kept per Entra log when the operator sets no row limit.
LOG_SAMPLE_LIMIT = 500

# Breach-sweep audit read: one filtered GET per activity name, so a domain added weeks ago is found even when the
# 500-row ``directoryAudits`` sample no longer reaches it. Exact ``activityDisplayName`` strings, pinned from
# Microsoft's reference: https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities
# (category DirectoryManagement). A name outside this set is ignored, never sent as a filter.
BREACH_AUDIT_ACTIVITIES: tuple[str, ...] = (
    "Add unverified domain",
    "Add verified domain",
    "Verify domain",
    "Set domain authentication",
    "Set federation settings on domain",
)
BREACH_AUDIT_SECTION = "breachAudits"
BREACH_AUDIT_DEFAULT_WINDOW_DAYS = 30
# Row ceiling per activity name, applied as the read limit: a read cut at it is a coverage gap, not a sample.
BREACH_AUDIT_MAX_ROWS = 5000
BREACH_AUDIT_ENDPOINT = "/auditLogs/directoryAudits"


def _iso(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _window_days(context: dict[str, Any]) -> int:
    days = context.get("breach_window_days")
    return days if isinstance(days, int) and not isinstance(days, bool) and days > 0 else BREACH_AUDIT_DEFAULT_WINDOW_DAYS


def _odata_quote(value: str) -> str:
    return value.replace("'", "''")


class SecurityCollector(Collector):
    name = "security"
    # Reads events between ``--since`` and ``--until``: a resumed run under another window re-runs it.
    time_windowed = True
    description = "Sign-in and directory audit signals from Microsoft Graph."
    required_permissions = [
        "AuditLog.Read.All",
    ]

    def run(self, context: dict[str, Any]) -> CollectorResult:
        client: GraphClient = context["client"]
        top = context.get("top")
        page_size = context.get("page_size")
        since = context.get("since")
        until = context.get("until")
        filter_clauses: list[str] = []
        if since:
            filter_clauses.append(f"createdDateTime ge {since}")
        if until:
            filter_clauses.append(f"createdDateTime le {until}")
        sign_in_params = {"$filter": " and ".join(filter_clauses)} if filter_clauses else {}
        directory_filter_clauses: list[str] = []
        if since:
            directory_filter_clauses.append(f"activityDateTime ge {since}")
        if until:
            directory_filter_clauses.append(f"activityDateTime le {until}")
        directory_audit_params = {"$filter": " and ".join(directory_filter_clauses)} if directory_filter_clauses else {}
        queries = {
            # Event logs are the most recent events, a sample by design: without --since/--until an
            # unbounded read of a large tenant's logs is not practical. An explicit --top below the
            # sample size is still recorded as a coverage gap.
            "signIns": {
                "endpoint": "/auditLogs/signIns",
                "params": sign_in_params,
                "sample_limit": LOG_SAMPLE_LIMIT,
            },
            "directoryAudits": {
                "endpoint": "/auditLogs/directoryAudits",
                "params": directory_audit_params,
                "sample_limit": LOG_SAMPLE_LIMIT,
            },
        }
        payload, coverage = run_graph_endpoints(
            self.name,
            client,
            queries,
            top=top,
            page_size=page_size,
            chunk_writer=context.get("chunk_writer"),
            log_event=context.get("audit_logger"),
        )
        breach_section, breach_coverage = self._breach_audits(context, client, page_size)
        payload[BREACH_AUDIT_SECTION] = breach_section
        coverage = [*coverage, breach_coverage]
        total = sum(item.get("item_count", 0) for item in coverage)
        partial = any(item.get("status") != "ok" for item in coverage)
        return CollectorResult(
            name=self.name,
            status="partial" if partial else "ok",
            payload=payload,
            item_count=total,
            message="security collector completed with partial errors" if partial else "",
            coverage=coverage,
        )

    def _breach_audits(
        self, context: dict[str, Any], client: GraphClient, page_size: int | None
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """The filtered breach-sweep audit read as one section and one coverage row.

        The window is ``--since``/``--until`` when given, else the last ``breach_window_days`` (default 30) up to now.
        Rows are merged across activity names (deduplicated by id); ``activities`` records each name's own outcome.
        The operator's ``--top`` does not apply: a read cut at the ceiling is a gap, never a sample.
        """
        requested = context.get("breach_audit_activities")
        names = BREACH_AUDIT_ACTIVITIES if requested is None else tuple(
            name for name in dict.fromkeys(requested if isinstance(requested, (list, tuple)) else ())
            if name in BREACH_AUDIT_ACTIVITIES
        )
        now = datetime.now(UTC)
        window_end = context.get("until") or _iso(now)
        window_start = context.get("since") or _iso(now - timedelta(days=_window_days(context)))
        section: dict[str, Any] = {"value": [], "window_start": window_start, "window_end": window_end, "activities": []}
        row: dict[str, Any] = {
            "collector": self.name,
            "type": "graph",
            "name": BREACH_AUDIT_SECTION,
            "endpoint": BREACH_AUDIT_ENDPOINT,
            "api_version": "v1.0",
            "status": "ok",
            "page": True,
            "item_count": 0,
            "collection_truncated": False,
            "duration_ms": 0.0,
            "error_class": None,
            "error": None,
        }
        if not names:
            section["not_assessed_reason"] = "no_valid_activities"
            section["error_class"] = "missing_argument"
            section["error"] = "No pinned breach-audit activity names were requested; nothing was read."
            row.update(status="failed", error_class="missing_argument", error=section["error"])
            return section, row
        specs = {}
        for index, name in enumerate(names):
            clauses = [
                f"activityDateTime ge {window_start}",
                f"activityDateTime le {window_end}",
                f"activityDisplayName eq '{_odata_quote(name)}'",
            ]
            specs[f"{BREACH_AUDIT_SECTION}.{index}"] = {
                "endpoint": BREACH_AUDIT_ENDPOINT,
                "params": {"$filter": " and ".join(clauses)},
                "inline": True,
            }
        sub_payload, sub_coverage = run_graph_endpoints(
            self.name, client, specs, BREACH_AUDIT_MAX_ROWS, page_size=page_size, log_event=context.get("audit_logger")
        )
        seen: set[str] = set()
        errors: list[str] = []
        truncated_rows: int | None = None
        for key, sub_row, name in zip(specs, sub_coverage, names, strict=True):
            part = sub_payload.get(key) or {}
            rows = part.get("value") if isinstance(part.get("value"), list) else []
            for item in rows:
                item_id = str(item.get("id") or "") if isinstance(item, dict) else ""
                if item_id and item_id not in seen:
                    seen.add(item_id)
                    section["value"].append(item)
            cut = bool(part.get("collection_truncated"))
            section["activities"].append(
                {
                    "activity": name,
                    "status": sub_row.get("status"),
                    "item_count": len(rows),
                    "collection_truncated": cut,
                    **({"error_class": sub_row["error_class"]} if sub_row.get("error_class") else {}),
                }
            )
            if sub_row.get("status") == "failed":
                errors.append(f"{name}: {sub_row.get('error_class') or 'failed'}")
            elif cut:
                truncated_rows = max(truncated_rows or 0, len(rows))
        row["item_count"] = len(section["value"])
        row["duration_ms"] = round(sum(float(item.get("duration_ms") or 0) for item in sub_coverage), 2)
        section["item_count"] = len(section["value"])
        if len(errors) == len(names):
            row.update(status="failed", error_class=sub_coverage[0].get("error_class"), error="; ".join(errors))
            section.update(error=row["error"], error_class=row["error_class"])
        elif errors:
            row.update(status="partial", error_class="incomplete_evidence", error="; ".join(errors))
            section.update(error=row["error"], error_class="incomplete_evidence")
        if truncated_rows is not None:
            record_truncation(
                row,
                list_name=BREACH_AUDIT_SECTION,
                rows=truncated_rows,
                limit=BREACH_AUDIT_MAX_ROWS,
                reason=REASON_OPERATOR_LIMIT,
            )
            section["collection_truncated"] = True
            section["truncation_reason"] = REASON_OPERATOR_LIMIT
        else:
            section["collection_truncated"] = False
        return section, row

    @staticmethod
    def _safe_count(payload: dict[str, Any]) -> int:
        if not payload or "value" not in payload:
            return 0
        return len(payload["value"]) if isinstance(payload["value"], list) else 0
