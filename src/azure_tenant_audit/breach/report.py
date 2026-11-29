"""The ``breach_sweep`` block of the report pack: one answer per catalogue signal.

Every signal of the provider reads exactly one of three statuses:

* ``found``: a breach rule of the signal raised a finding (the signal has no wave 1 rule of its own: a mapped hygiene
  rule did). Waived findings do not count.
* ``clear``: every section the signal reads was collected completely and nothing was raised.
* ``not_assessed``: something the signal needs is missing or incomplete; ``reason`` says what. Absence of evidence is
  never reported as clear.

Reasons: ``collector_not_run``, ``collector_blocked:<collector>``, ``collector_partial:<collector>``,
``section_absent``, ``audit_span_short:<days>``, ``subject_scoped`` and ``wave_2_planned``. A found signal keeps
the same gaps in ``limits``, so a reader sees what the run could not read. Nothing here reads a tenant: the block is
built from the catalogue, the findings, the coverage ledger and the normalised snapshot.
"""
from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from . import DEFAULT_WINDOW_DAYS, catalogue

STATUS_FOUND = "found"
STATUS_CLEAR = "clear"
STATUS_NOT_ASSESSED = "not_assessed"

# The collector that writes each normalised section a signal names. A section exists in the snapshot whether or not
# its collector ran, so the coverage ledger, not the section, says what was read.
SECTION_COLLECTORS: dict[str, dict[str, str]] = {
    "m365": {
        "application_consents": "app_consent",
        "application_credential_objects": "app_credentials",
        "breach_audit_events": "security",
        "cross_tenant_default_objects": "cross_tenant_access",
        "cross_tenant_partner_objects": "cross_tenant_access",
        "domain_hybrid_objects": "domains_hybrid",
        "exchange_policy_objects": "exchange_policy",
        "inbox_rule_objects": "mailbox_forwarding",
        "mailbox_setting_objects": "mailbox_forwarding",
        "policies": "conditional_access",
        "role_assignments": "identity",
        "service_principal_credential_objects": "app_credentials",
        "service_principals": "app_consent",
    },
    "gws": {
        "google_breach_events": "google_breach_events",
        "google_mailbox_settings": "google_gmail_settings",
        "google_oauth_grants": "google_directory",
        "google_role_assignments": "google_directory",
        "google_users": "google_directory",
    },
}
# Sections that come from a bounded audit-log read: their read-state record says how far back the run could see.
AUDIT_SECTIONS = {"m365": "breach_audit_events", "gws": "google_breach_events"}
# A Gmail signal read as the delegated admin only is one mailbox, not the tenant (see normalize ``subject_scope``).
SUBJECT_SCOPED = {"gws": {"google_mailbox_settings": "google_gmail_settings"}}
SUBJECT_SCOPE_ADMIN = "admin"

# Limits a reader must know whatever the run found. Short stable codes; docs/guides/breach-sweep.md explains each.
STATIC_LIMITS: dict[str, list[str]] = {
    "m365.mail_forwarding_rule": ["inbox_rules_hidden_from_graph_not_visible"],
    "m365.domain_federation": ["audit_retention_7_days_free_30_days_p1"],
    "gws.dwd_client": ["dwd_clients_not_listable_events_only", "audit_retention_about_6_months"],
    "gws.super_admin": ["audit_retention_about_6_months"],
}
_PROVIDER_FOR_PLATFORM = {"m365": "m365", "google_workspace": "gws"}
_COMPLETE_PREFIXES = ("complete", "ok")
# Finding ids listed per signal; ``finding_count`` is the full number, so the block stays small on a noisy tenant.
MAX_LISTED_FINDINGS = 10


def provider_for_platform(platform: Any) -> str | None:
    """The catalogue provider for a manifest platform (``m365``, ``google_workspace``); None for anything else."""
    return _PROVIDER_FOR_PLATFORM.get(str(platform or ""))


def _records(snapshot: Mapping[str, Any], section: str) -> list[dict[str, Any]] | None:
    """A section's record rows; None when the section is absent."""
    payload = snapshot.get(section)
    rows = payload.get("records") if isinstance(payload, Mapping) else payload
    return [dict(item) for item in rows if isinstance(item, Mapping)] if isinstance(rows, list) else None


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _ledger_status(ledger: list[dict[str, Any]], collector: str) -> str:
    """``ok``, ``not_run``, ``blocked`` or ``partial`` for a collector, from its coverage-ledger row."""
    for row in ledger:
        if row.get("collector") == collector:
            status = str(row.get("coverage_status") or "")
            if status.startswith(_COMPLETE_PREFIXES):
                return "ok"
            if status == "partial_success":
                return "partial"
            if status == "blocked_permission":
                return "blocked"
            return "not_run"
    return "not_run"


def _audit_span(snapshot: Mapping[str, Any], provider: str) -> dict[str, Any] | None:
    """What the audit-log read covered: ``window_start``, ``window_end`` and whole ``days`` from the section's
    read-state record; None when there is no such record or its times do not parse."""
    section = AUDIT_SECTIONS[provider]
    for record in _records(snapshot, section) or []:
        if str(record.get("kind") or "").endswith("_read_state"):
            start, end = _parse_time(record.get("window_start")), _parse_time(record.get("window_end"))
            if start is None or end is None or end < start:
                return None
            return {
                "window_start": start.isoformat().replace("+00:00", "Z"),
                "window_end": end.isoformat().replace("+00:00", "Z"),
                "days": (end - start).days,
                "complete": record.get("complete") is not False,
            }
    return None


def _gaps(
    signal: Mapping[str, Any], snapshot: Mapping[str, Any], ledger: list[dict[str, Any]], window: int,
    span: Mapping[str, Any] | None,
) -> list[str]:
    provider = signal["provider"]
    collectors = SECTION_COLLECTORS[provider]
    gaps: list[str] = []

    def add(reason: str) -> None:
        if reason not in gaps:
            gaps.append(reason)

    for section in signal.get("required_sections") or []:
        collector = collectors.get(section)
        state = _ledger_status(ledger, collector) if ledger and collector else "ok"
        if state == "not_run":
            add("collector_not_run")
        elif _records(snapshot, section) is None:
            add("section_absent")
        elif state == "blocked":
            add(f"collector_blocked:{collector}")
        elif state == "partial":
            add(f"collector_partial:{collector}")
        collector_scope = SUBJECT_SCOPED.get(provider, {}).get(section)
        scope = (snapshot.get("snapshot") or {}).get("subject_scope") if isinstance(snapshot.get("snapshot"), Mapping) else None
        if collector_scope and isinstance(scope, Mapping) and scope.get(collector_scope) == SUBJECT_SCOPE_ADMIN:
            add("subject_scoped")
    audit = AUDIT_SECTIONS[provider]
    if audit in (signal.get("required_sections") or []) and not any(
        gap in ("collector_not_run", "section_absent") or gap.startswith("collector_") for gap in gaps
    ):
        if span is None:
            add("section_absent")
        elif not span["complete"]:
            add(f"collector_partial:{collectors[audit]}")
        elif span["days"] < window:
            add(f"audit_span_short:{span['days']}")
    return gaps


def _finding_ids(findings: list[dict[str, Any]], rule_ids: list[str]) -> list[str]:
    wanted = set(rule_ids)
    return sorted({str(item["id"]) for item in findings if item.get("rule_id") in wanted and item.get("id")})


def _open_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    from ..waivers import is_accepted_status

    return [item for item in findings if isinstance(item, Mapping) and not is_accepted_status(item.get("status"))]


def build_breach_sweep(
    *,
    provider: str,
    findings: list[dict[str, Any]],
    normalized_snapshot: Mapping[str, Any] | None,
    coverage_ledger: list[dict[str, Any]] | None,
    window_days: int | None = None,
) -> dict[str, Any] | None:
    """The report block for ``provider`` (``m365`` or ``gws``), or None when no signal's collectors ran at all, so a
    run that never looked at breach evidence carries no block (and an older bundle stays as it was)."""
    snapshot = normalized_snapshot if isinstance(normalized_snapshot, Mapping) else {}
    ledger = [dict(row) for row in coverage_ledger or [] if isinstance(row, Mapping)]
    window = window_days if isinstance(window_days, int) and window_days >= 1 else DEFAULT_WINDOW_DAYS
    open_findings = _open_findings([item for item in findings if isinstance(item, Mapping)])
    span = _audit_span(snapshot, provider)
    rows: list[dict[str, Any]] = []
    for signal in catalogue(provider):
        rule_ids, supporting = list(signal.get("rule_ids") or []), list(signal.get("supporting_rule_ids") or [])
        mapping_only = not rule_ids and bool(supporting)
        planned = signal.get("wave") != 1 or not (rule_ids or supporting)
        # A planned signal answers nothing yet: its mapped hygiene findings are context only.
        deciding = [] if planned else _finding_ids(open_findings, supporting if mapping_only else rule_ids)
        context = [] if mapping_only and not planned else _finding_ids(open_findings, supporting)
        gaps = [] if planned else _gaps(signal, snapshot, ledger, window, span)
        limits = [*gaps, *STATIC_LIMITS.get(signal["id"], [])]
        if planned:
            status, reason = STATUS_NOT_ASSESSED, "wave_2_planned"
        elif deciding:
            status, reason = STATUS_FOUND, None
        elif gaps:
            status, reason = STATUS_NOT_ASSESSED, gaps[0]
        else:
            status, reason = STATUS_CLEAR, None
        rows.append(
            {
                "id": signal["id"],
                "provider": provider,
                "title": signal.get("title") or signal["id"],
                "wave": signal["wave"],
                "status": status,
                "reason": reason,
                "finding_count": len(deciding),
                "finding_ids": deciding[:MAX_LISTED_FINDINGS],
                "supporting_finding_ids": context[:MAX_LISTED_FINDINGS],
                "limits": limits,
            }
        )
    if all(row["reason"] in ("collector_not_run", "wave_2_planned") for row in rows):
        return None
    counts = {key: sum(1 for row in rows if row["status"] == key) for key in (STATUS_FOUND, STATUS_CLEAR, STATUS_NOT_ASSESSED)}
    return {"window_days": window, "audit_span": span, "counts": counts, "signals": rows}


def render_markdown_lines(block: Mapping[str, Any]) -> list[str]:
    """Markdown lines for the block (shared by the report writer); empty when ``block`` is empty."""
    signals = [row for row in block.get("signals") or [] if isinstance(row, Mapping)]
    if not signals:
        return []
    counts = block.get("counts") if isinstance(block.get("counts"), Mapping) else {}
    lines = [
        "## Breach sweep",
        "",
        f"Window: {block.get('window_days')} days. Found {counts.get('found', 0)}, clear {counts.get('clear', 0)}, "
        f"not assessed {counts.get('not_assessed', 0)}. Not assessed is not clear.",
        "",
    ]
    span = block.get("audit_span")
    if isinstance(span, Mapping):
        lines.extend([f"Audit log read: {span.get('window_start')} to {span.get('window_end')} ({span.get('days')} days).", ""])
    for row in signals:
        detail = f"{row.get('finding_count') or 0} finding(s)" if row.get("finding_ids") else ""
        if row.get("reason"):
            detail = str(row["reason"])
        elif row.get("supporting_finding_ids"):
            detail = f"{len(row['supporting_finding_ids'])} supporting finding(s)"
        lines.append(f"- {row.get('id')}: {row.get('status')}" + (f" ({detail})" if detail else ""))
        for limit in row.get("limits") or []:
            lines.append(f"  - limit: {limit}")
    lines.append("")
    return lines

