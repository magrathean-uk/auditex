from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from ..breach import (
    ENTRA_FREE_RETENTION_DAYS,
    audit_activities,
    entra_licence_retention_days,
    sanitise_audit_row,
)
from ..breach._build import parse_time
from ..collection_gaps import REASON_OPERATOR_LIMIT, TIME_WINDOW_KEY, sampling
from ..graph import GraphClient
from .base import (
    Collector,
    CollectorResult,
    context_limit,
    record_truncation,
    run_graph_endpoints,
)

# Most recent events kept per Entra log when the operator sets no row limit.
LOG_SAMPLE_LIMIT = 500

# Breach-sweep audit read: one filtered GET per activity name, beyond the 500-row ``directoryAudits`` sample.
# The ``activityDisplayName`` wire strings live in ``configs/breach-signals.json``. Microsoft's reference is:
# https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities
# See ``conditional_access_audit.py`` for Microsoft's case-sensitive match for the CA update activity.
# A name outside that set is ignored, never sent as a filter.
BREACH_AUDIT_ACTIVITIES: tuple[str, ...] = audit_activities("m365")
BREACH_AUDIT_SECTION = "breachAudits"
BREACH_AUDIT_DEFAULT_WINDOW_DAYS = 30
# Row ceiling per activity name, applied as the read limit: a read cut at it is a coverage gap, not a sample.
BREACH_AUDIT_MAX_ROWS = 5000
BREACH_AUDIT_ENDPOINT = "/auditLogs/directoryAudits"
# A window start within this of the retention edge still counts as covered (clock skew, second truncation).
_RETENTION_TOLERANCE = timedelta(hours=1)


def _iso(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _window_days(context: dict[str, Any]) -> int:
    days = context.get("breach_window_days")
    return days if isinstance(days, int) and not isinstance(days, bool) and days > 0 else BREACH_AUDIT_DEFAULT_WINDOW_DAYS


def _odata_quote(value: str) -> str:
    return value.replace("'", "''")


def mark_time_window(payload: dict[str, Any], since: str | None, until: str | None) -> None:
    """Name the ``--since``/``--until`` window on each event log read over it: events outside it were not read, so a
    rule that finds nothing in the log has not passed."""
    if not (since or until):
        return
    for key in ("signIns", "directoryAudits"):
        if isinstance(payload.get(key), dict):
            payload[key][TIME_WINDOW_KEY] = {"since": since or None, "until": until or None}


def _breach_note(coverage: list[dict[str, Any]]) -> str:
    """A note (not a status) when only the breach-sweep read was incomplete; the breach signals carry the verdict."""
    row = next((item for item in coverage if item.get("name") == BREACH_AUDIT_SECTION and item.get("status") != "ok"), None)
    return "" if row is None else f"breach audit read {row.get('status')}: only the breach signals are affected"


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
        mark_time_window(payload, since, until)
        if "entra_retention_days" in context and context["entra_retention_days"] is None and not context.get("licensing_read_attempted"):
            # Reuse the existing directory-read grant when licensing has not supplied a usable SKU read.
            # A denied or malformed read remains unknown and the audit uses its conservative default.
            licensing, licensing_coverage = run_graph_endpoints(
                self.name, client, {"subscribedSkus": {"endpoint": "/subscribedSkus", "apply_top": False, "inline": True}},
                top=None, log_event=context.get("audit_logger"),
            )
            coverage.extend(licensing_coverage)
            context = {**context, "entra_retention_days": entra_licence_retention_days(licensing)}
        breach_section, breach_coverage = self._breach_audits(context, client, page_size)
        payload[BREACH_AUDIT_SECTION] = breach_section
        coverage = [*coverage, breach_coverage]
        total = sum(item.get("item_count", 0) for item in coverage)
        # The licence read only sets the breach retention basis; a failure falls back to the conservative default.
        # The breach read is scoped to its own coverage row and section: a partial or failed ``breachAudits`` read makes
        # only the breach signals partial or not assessed (they read the section's own state), never the sign-in and
        # directory-audit rules, which the collector's status decides.
        partial = any(
            item.get("status") != "ok" for item in coverage
            if item.get("name") not in {BREACH_AUDIT_SECTION, "subscribedSkus"}
        )
        return CollectorResult(
            name=self.name,
            status="partial" if partial else "ok",
            payload=payload,
            item_count=total,
            message="security collector completed with partial errors" if partial else _breach_note(coverage),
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
        requested_names = tuple(dict.fromkeys(requested if isinstance(requested, (list, tuple)) else ()))
        names = BREACH_AUDIT_ACTIVITIES if requested is None else tuple(
            name for name in requested_names if name in BREACH_AUDIT_ACTIVITIES
        )
        # A requested name outside the pinned set (a typo) is never sent, and is recorded as a failed stream so the
        # rule it was meant for cannot read clear on the strength of the names that did match.
        unknown = () if requested is None else tuple(name for name in requested_names if name not in BREACH_AUDIT_ACTIVITIES)
        now = datetime.now(UTC)
        end_at = parse_time(context.get("until")) if context.get("until") else now
        start_at = parse_time(context.get("since")) if context.get("since") else (
            end_at - timedelta(days=_window_days(context)) if end_at is not None else None
        )
        window_start = _iso(start_at) if start_at is not None else str(context.get("since") or "")
        window_end = _iso(end_at) if end_at is not None else str(context.get("until") or "")
        # ``breach_window_days`` is the effective window this read was made for: a resume under a longer one re-runs it.
        section: dict[str, Any] = {
            "value": [],
            "window_start": window_start,
            "window_end": window_end,
            "breach_window_days": _window_days(context),
            "activities": [],
        }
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
        if start_at is None or end_at is None or start_at >= end_at:
            section["not_assessed_reason"] = "invalid_window"
            section["error_class"] = "invalid_argument"
            section["error"] = "The breach audit window is unreadable or its start is not before its end; nothing was read."
            row.update(status="failed", error_class="invalid_argument", error=section["error"])
            return section, row
        if not names:
            section["not_assessed_reason"] = "no_valid_activities"
            section["error_class"] = "missing_argument"
            section["error"] = "No pinned breach-audit activity names were requested; nothing was read."
            row.update(status="failed", error_class="missing_argument", error=section["error"])
            return section, row
        # Entra keeps directory audits for a limited time; a window reaching further back than that is partial.
        # ``entra_retention_days`` is given only when the licence was read; an unknown licence gets the conservative
        # 7 days, labelled ``default`` (never ``licence``).
        given = context.get("entra_retention_days")
        known = isinstance(given, int) and not isinstance(given, bool) and given > 0
        retention = given if known else ENTRA_FREE_RETENTION_DAYS
        section["retention_days"] = retention
        section["retention_basis"] = "licence" if known else "default"
        covered_start = max(start_at, now - timedelta(days=retention))
        section["covered_start"] = _iso(covered_start)
        section["retention_limited"] = covered_start - start_at > _RETENTION_TOLERANCE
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
        # ``--top`` never cuts the read of a run. An access check only asks whether the log can be read.
        limit = min(context_limit(context) or BREACH_AUDIT_MAX_ROWS, BREACH_AUDIT_MAX_ROWS) if sampling() else BREACH_AUDIT_MAX_ROWS
        sub_payload, sub_coverage = run_graph_endpoints(
            self.name, client, specs, limit, page_size=page_size, log_event=context.get("audit_logger")
        )
        if any(sub_row.get("bounded_sample") for sub_row in sub_coverage):
            row["bounded_sample"] = True
        seen: set[str] = set()
        errors: list[str] = []
        truncated_rows: int | None = None
        malformed = 0
        for key, sub_row, name in zip(specs, sub_coverage, names, strict=True):
            part = sub_payload.get(key) if isinstance(sub_payload.get(key), dict) else {}
            # GraphClient refuses a page without its list, so that stream arrives failed. A client that hands the whole
            # answer over can still deliver one: none of it is kept, and the stream failed.
            if sub_row.get("status") != "failed" and not isinstance(part.get("value"), list):
                sub_row = {**sub_row, "status": "failed", "error_class": "malformed_response"}
            rows = part.get("value") if isinstance(part.get("value"), list) else []
            for item in rows:
                kept = sanitise_audit_row(item)
                if kept is None:
                    malformed += 1  # counted, never kept: the rules read the section partial
                elif kept["id"] not in seen:
                    seen.add(kept["id"])
                    section["value"].append(kept)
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
        all_reads_failed = len(errors) == len(names)
        for name in unknown:
            section["activities"].append(
                {"activity": name, "status": "failed", "item_count": 0, "collection_truncated": False,
                 "error_class": "unknown_activity"}
            )
            errors.append("unrecognised activity name requested: unknown_activity")
        if malformed:
            section["malformed_rows"] = malformed
        row["item_count"] = len(section["value"])
        row["duration_ms"] = round(sum(float(item.get("duration_ms") or 0) for item in sub_coverage), 2)
        section["item_count"] = len(section["value"])
        if all_reads_failed:
            first_error = section["activities"][0].get("error_class")
            row.update(status="failed", error_class=first_error, error="; ".join(errors))
            section.update(error=row["error"], error_class=row["error_class"])
        elif errors:
            row.update(status="partial", error_class="incomplete_evidence", error="; ".join(errors))
            section.update(error=row["error"], error_class="incomplete_evidence")
        if section["retention_limited"] and row["status"] == "ok":
            row.update(
                status="partial",
                error_class="incomplete_evidence",
                error=f"Directory audit retention is {retention} days ({section['retention_basis']}); "
                f"events before {section['covered_start']} are no longer available.",
            )
        if truncated_rows is not None:
            record_truncation(
                row,
                list_name=BREACH_AUDIT_SECTION,
                rows=truncated_rows,
                limit=limit,
                reason=REASON_OPERATOR_LIMIT,
            )
            section["collection_truncated"] = True
            section["truncation_reason"] = REASON_OPERATOR_LIMIT
        else:
            section["collection_truncated"] = False
        return section, row
