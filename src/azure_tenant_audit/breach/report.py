"""The ``breach_sweep`` block of the report pack: one answer per catalogue signal.

Every signal of the provider reads exactly one of four statuses:

* ``found``: a breach rule of the signal raised a finding (built-in wave 1 mappings can also be answered by hygiene
  rules; a signal's ``found`` parameter names mapped hygiene rules that decide it too). Waived findings do not count.
* ``clear``: every section and audit stream the signal needs was read in full for the window and nothing is open. A
  finding that was raised and waived is marked: ``accepted_finding_count`` and the limit ``waived_findings:<n>``.
* ``partial``: the signal was judged on less than was asked (a read cut short, a window longer than the log keeps, a
  missing audit stream, a collector that finished partially). ``reason`` says what; it is never read as clear.
* ``not_assessed``: the signal could not be judged (collector not run, blocked or failed, absent or unreadable
  evidence, Gmail read for one mailbox only, or a partner-addition rule with too short an audit span). ``reason``
  says what. A hit from the one mailbox stays as a supporting finding.

Where each status comes from, with no second opinion: the coverage ledger (collector ran, was blocked, partial); the
per-rule ``gaps`` and ``partials`` of the rule modules (audit streams, retention, hidden inbox-rule state, Conditional
Access modified time, consent ownership); and, for Google Workspace, the ``google_breach_events`` read state (bounds,
``complete``, ``removal_stream_complete``). A found signal keeps the same gaps in ``limits``, so a reader sees what the
run could not read. Nothing here reads a tenant: the block is built from the catalogue, the findings, the coverage
ledger and the normalised snapshot.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from typing import Any

from . import (
    DEFAULT_WINDOW_DAYS,
    catalogue,
    coverage_checks,
    partners,
    signal_context,
)
from ._build import parse_time as _build_parse_time

STATUS_FOUND = "found"
STATUS_CLEAR = "clear"
STATUS_PARTIAL = "partial"
STATUS_NOT_ASSESSED = "not_assessed"
STATUSES = (STATUS_FOUND, STATUS_CLEAR, STATUS_PARTIAL, STATUS_NOT_ASSESSED)

# The collectors that write each normalised section a signal names; the signal needs every one of them. A section
# is left out of the snapshot when it is empty, so the coverage ledger, not the section, says what was read.
SECTION_COLLECTORS: dict[str, dict[str, tuple[str, ...]]] = {
    "m365": {
        "application_consents": ("app_consent",),
        "application_credential_objects": ("app_credentials",),
        "breach_audit_events": ("security",),
        "break_glass_assessment": ("conditional_access", "identity"),
        "conditional_access_graph": ("conditional_access",),
        "cross_tenant_default_objects": ("cross_tenant_access",),
        "cross_tenant_partner_objects": ("cross_tenant_access",),
        "domain_hybrid_objects": ("domains_hybrid",),
        "exchange_policy_objects": ("exchange_policy",),
        "inbox_rule_objects": ("mailbox_forwarding",),
        "mailbox_setting_objects": ("mailbox_forwarding",),
        "role_assignments": ("identity",),
        "service_principal_credential_objects": ("app_credentials",),
        "service_principals": ("identity", "app_consent"),
    },
    "gws": {
        "google_breach_events": ("google_breach_events",),
        "google_mailbox_settings": ("google_gmail_settings",),
        "google_oauth_grants": ("google_directory",),
        "google_role_assignments": ("google_directory",),
        "google_users": ("google_directory",),
    },
}
# Sections written from a bounded audit-log read: a record of the section, not the ledger, says how far it read.
AUDIT_SECTIONS = {"m365": "breach_audit_events", "gws": "google_breach_events"}
GWS_READ_STATE = "google_breach_events_read_state"
# Every pinned event of the Google breach read failed, or every event a signal is decided by.
ACTIVITY_READ_FAILED = "activity_read_failed"
M365_WINDOW_RECORD = "breach_audit_window"
# A Gmail signal read as the delegated admin only is one mailbox, not the tenant (see normalize ``subject_scope``).
SUBJECT_SCOPED = {"gws": {"google_mailbox_settings": "google_gmail_settings"}}
SUBJECT_SCOPE_ADMIN = "admin"
# Sections whose own error records mean part of a section could not be read.
SECTION_ERRORS = {"gws": {"google_oauth_grants": ("google_oauth_grant_errors", "oauth_grants_unreadable")}}

# Limits a reader must know whatever the run found. Short stable codes; docs/guides/breach-sweep.md explains each.
STATIC_LIMITS: dict[str, list[str]] = {
    "m365.mail_forwarding_rule": ["inbox_rules_hidden_from_graph_not_visible"],
    "m365.domain_federation": ["audit_retention_7_days_free_30_days_p1"],
    "gws.dwd_client": ["dwd_clients_not_listable_events_only", "audit_retention_about_6_months"],
    "gws.super_admin": ["audit_retention_about_6_months"],
}
_PROVIDER_FOR_PLATFORM = {"m365": "m365", "google_workspace": "gws"}
# A live read ends when collection ends, a little before the block is built; that gap is not short. An offline replay
# pins ``now`` (its as-of) and is compared exactly: a replay a minute short at either edge is short.
INTERVAL_TOLERANCE = timedelta(hours=1)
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


def _iso(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _ledger_status(ledger: list[dict[str, Any]], collector: str) -> str:
    """``ok``, ``partial``, ``blocked``, ``failed`` or ``not_run`` for a collector, from its coverage-ledger row."""
    for row in ledger:
        if row.get("collector") == collector:
            status = str(row.get("coverage_status") or "")
            if status.startswith("complete"):
                return "ok"
            if status == "partial_success":
                return "partial"
            if status == "blocked_permission":
                return "blocked"
            if status == "failed_runtime":
                return "failed"
            return "not_run"
    return "not_run"


def _audit_span(snapshot: Mapping[str, Any], provider: str) -> dict[str, Any] | None:
    """What the audit-log read covered, from the section's own record; None when there is none, it cannot be read or
    no stream returned an answer.

    ``window_start`` and ``window_end`` are the bounds asked for; ``days`` is the whole days actually covered (from
    ``covered_start`` when the log keeps less than the window); ``complete`` is true only for a read with no gap.
    """
    rows = _records(snapshot, AUDIT_SECTIONS[provider]) or []
    if provider == "m365":
        record = next((row for row in rows if row.get("kind") == M365_WINDOW_RECORD), None)
        if record is None or record.get("state") == "not_assessed":
            return None
        complete = record.get("state") == "read"
    else:
        record = next((row for row in reversed(rows) if row.get("kind") == GWS_READ_STATE), None)
        if record is None or record.get("incomplete_reason") == ACTIVITY_READ_FAILED:
            return None
        complete = record.get("complete") is True
    start, end = _build_parse_time(record.get("window_start")), _build_parse_time(record.get("window_end"))
    covered = _build_parse_time(record.get("covered_start")) or start
    if start is None or end is None or end <= start or covered is None:
        return None
    span: dict[str, Any] = {
        "window_start": _iso(start),
        "window_end": _iso(end),
        "days": max((end - covered).days, 0),
        "complete": complete,
    }
    retention = record.get("retention_days")
    if isinstance(retention, int) and not isinstance(retention, bool):
        span["covered_start"], span["retention_days"] = _iso(covered), retention
    return span


def _section_gaps(
    signal: Mapping[str, Any], parameters: Mapping[str, Any], snapshot: Mapping[str, Any], ledger: list[dict[str, Any]],
    hard: list[str], soft: list[str],
) -> None:
    """Coverage-ledger and section gaps: a collector that did not run, was blocked or failed is a hard gap; one that
    finished partially is a soft gap. An empty section is absent from the snapshot, so a section the ledger shows read
    in full counts as read, empty; with no ledger at all only a present section does. The catalogue can name the
    collectors for new sections in ``parameters.section_collectors``."""
    provider = signal["provider"]
    mapping = SECTION_COLLECTORS[provider]
    extra = parameters.get("section_collectors")
    audit = AUDIT_SECTIONS[provider]
    scope = (snapshot.get("snapshot") or {}).get("subject_scope") if isinstance(snapshot.get("snapshot"), Mapping) else None

    def add(bucket: list[str], reason: str) -> None:
        if reason not in bucket:
            bucket.append(reason)

    for section in signal.get("required_sections") or []:
        collectors = extra.get(section, mapping.get(section)) if isinstance(extra, Mapping) else mapping.get(section)
        if not isinstance(collectors, (list, tuple)) or not collectors or not all(isinstance(name, str) and name for name in collectors):
            add(hard, "section_unmapped")
            continue
        states = [_ledger_status(ledger, name) if ledger else "unknown" for name in collectors]
        broken = False
        for name, state in zip(collectors, states, strict=True):
            if state == "not_run":
                add(hard, "collector_not_run")
            elif state in ("blocked", "failed"):
                add(hard, f"collector_{state}:{name}")
            elif state == "partial" and section != audit:
                add(soft, f"collector_partial:{name}")
                continue
            else:
                continue
            broken = True
        if not broken and (section == audit or "unknown" in states) and _records(snapshot, section) is None:
            add(hard, "section_absent")
        errors = SECTION_ERRORS.get(provider, {}).get(section)
        if errors and _records(snapshot, errors[0]):
            add(soft, errors[1])
        owner = SUBJECT_SCOPED.get(provider, {}).get(section)
        if owner and isinstance(scope, Mapping) and scope.get(owner) == SUBJECT_SCOPE_ADMIN:
            add(hard, "subject_scoped")


def _rule_gaps(
    signal: Mapping[str, Any], snapshot: Mapping[str, Any], provider_gaps: Mapping[str, str],
    provider_partials: Mapping[str, str], hard: list[str], soft: list[str], limits: list[str],
) -> None:
    """The rule modules' own per-rule gaps and partials. A signal whose every rule could not be judged is a hard gap;
    one with some rules judged and some not is a soft gap, and each rule's reason is kept in ``limits``. Where an open
    finding of a mapped hygiene rule answers the signal, that rule and the ones mapped beside it are part of the answer: one
    that could not be judged leaves the signal partial."""
    # A signal with no breach rule of its own is judged by the hygiene rules it maps, so their gaps are its gaps.
    rule_ids = list(signal.get("rule_ids") or signal.get("supporting_rule_ids") or [])
    gapped = {rule: reason for rule, reason in provider_gaps.items() if rule in rule_ids}
    soft_by_rule = {rule: reason for rule, reason in provider_partials.items() if rule in rule_ids}
    for rule_id, reason in {**soft_by_rule, **gapped}.items():
        limits.append(f"{rule_id}:{reason}")
    if rule_ids and len(gapped) == len(rule_ids):
        hard.extend(reason for reason in dict.fromkeys(gapped.values()) if reason not in hard)
    else:
        soft.extend(reason for reason in dict.fromkeys([*gapped.values(), *soft_by_rule.values()]) if reason not in soft)
    if not hard and signal.get("rule_ids") and (signal.get("parameters") or {}).get("found"):
        from ..baselines import rule_inputs_gap

        for rule_id in signal.get("supporting_rule_ids") or []:
            reason = rule_inputs_gap(rule_id, snapshot)
            if reason:
                limits.append(f"{rule_id}:{reason}")
                soft.extend([reason] if reason not in soft else [])


def _gws_events(
    parameters: Mapping[str, Any], snapshot: Mapping[str, Any], span: Mapping[str, Any] | None, window: int, now: datetime, tolerance: timedelta,
    hard: list[str], soft: list[str], limits: list[str],
) -> None:
    """The Google breach-event read state: bounds, whole-read completeness and the removal stream.

    Saved bounds that reach back further than Reports keeps read ``retention_limited:<days>``; a covered interval
    (``covered_start`` to ``window_end``) that does not contain the rule interval ``[now - window, now]``, because it
    is short or ended before ``now`` (stale), reads ``audit_span_short:<days of the rule interval covered>``.
    """
    rows = _records(snapshot, AUDIT_SECTIONS["gws"]) or []
    states = [row for row in rows if row.get("kind") == GWS_READ_STATE]
    if not states:
        return  # the section gap already says why
    state = states[0]
    # Normalisation writes exactly one read state with real booleans; anything else is not a read this code made.
    if len(states) > 1 or any(type(state.get(key)) is not bool for key in ("complete", "removal_stream_complete")):
        hard.append("malformed_section")
        return
    if state.get("incomplete_reason") == ACTIVITY_READ_FAILED:
        hard.append(ACTIVITY_READ_FAILED)
        return
    if span is None:
        hard.append("window_unreadable")
        return
    if state["complete"] is not True:
        reason = state.get("incomplete_reason")
        reason = reason if isinstance(reason, str) and reason else "events_read_incomplete"
        (hard if reason == "malformed_section" else soft).append(reason)
    if state["removal_stream_complete"] is not True:
        limits.append("removal_stream_incomplete")
    failed, deciding = state.get("failed_events"), parameters.get("deciding_events")
    if isinstance(failed, list) and deciding and set(deciding) <= {name for name in failed if isinstance(name, str)}:
        hard.append(ACTIVITY_READ_FAILED)
    short = _interval_short(span, window, now, tolerance)
    if short is not None:
        soft.append(f"audit_span_short:{short}")


def _interval_short(span: Mapping[str, Any], window: int, now: datetime, tolerance: timedelta) -> int | None:
    """Whole days of ``[now - window, now]`` the span covered when it did not cover all of it; None when it did.
    ``tolerance`` is zero on a replay (exact) and ``INTERVAL_TOLERANCE`` on a live run."""
    end = _build_parse_time(span.get("window_end"))
    covered = _build_parse_time(span.get("covered_start") or span.get("window_start"))
    if end is None or covered is None:
        return 0
    rule_start = now - timedelta(days=window)
    if covered <= rule_start + tolerance and end + tolerance >= now:
        return None
    return max(int((min(end, now) - max(covered, rule_start)).total_seconds() // 86400), 0)


def _finding_ids(findings: list[dict[str, Any]], rule_ids: list[str]) -> list[str]:
    wanted = set(rule_ids)
    return sorted({str(item["id"]) for item in findings if item.get("rule_id") in wanted and item.get("id")})


def _split_accepted(findings: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """(open findings, findings somebody accepted)."""
    from ..waivers import is_accepted_status

    rows = [item for item in findings if isinstance(item, Mapping)]
    return ([item for item in rows if not is_accepted_status(item.get("status"))],
            [item for item in rows if is_accepted_status(item.get("status"))])


def build_breach_sweep(
    *,
    provider: str,
    findings: list[dict[str, Any]],
    normalized_snapshot: Mapping[str, Any] | None,
    coverage_ledger: list[dict[str, Any]] | None,
    window_days: int | None = None,
    now: datetime | None = None,
) -> dict[str, Any] | None:
    """The report block for ``provider`` (``m365`` or ``gws``), or None when no signal's collectors ran at all, so a
    run that never looked at breach evidence carries no block (and an older bundle stays as it was).

    ``now`` is the instant the rules judged the window at (an offline run's ``--as-of``); the audit read must cover
    ``[now - window, now]`` exactly. Without it (a live run) the current time is used, with ``INTERVAL_TOLERANCE`` for
    the gap between the end of the read and now, so an old read never reads clear for today."""
    snapshot = normalized_snapshot if isinstance(normalized_snapshot, Mapping) else {}
    ledger = [dict(row) for row in coverage_ledger or [] if isinstance(row, Mapping)]
    window = window_days if isinstance(window_days, int) and window_days >= 1 else DEFAULT_WINDOW_DAYS
    open_findings, accepted_findings = _split_accepted(findings)
    span = _audit_span(snapshot, provider)
    tolerance = timedelta(0) if isinstance(now, datetime) else INTERVAL_TOLERANCE
    as_of = now if isinstance(now, datetime) else datetime.now(UTC)
    as_of = as_of if as_of.tzinfo else as_of.replace(tzinfo=UTC)
    signals = catalogue(provider)
    if not signals:
        return None
    check_snapshot = dict(snapshot)
    provider_gaps: dict[str, str] = {}
    provider_partials: dict[str, str] = {}
    for check in coverage_checks(provider):
        gaps, partials = check(check_snapshot, window_days=window, now=as_of)
        provider_gaps.update(gaps)
        provider_partials.update(partials)
    rows: list[dict[str, Any]] = []
    for signal in signals:
        rule_ids, supporting = list(signal.get("rule_ids") or []), list(signal.get("supporting_rule_ids") or [])
        parameters = signal.get("parameters") if isinstance(signal.get("parameters"), Mapping) else {}
        # Mapped hygiene rules whose open finding answers the signal as found (external mailbox forwarding on the
        # mail signal); only rules the signal maps count.
        also = [rule for rule in parameters.get("found") or [] if rule in supporting]
        # A signal with no breach rule of its own is decided by its mapped hygiene rules.
        mapping_only = not rule_ids
        deciding_rules = supporting if mapping_only else [*rule_ids, *also]
        deciding = _finding_ids(open_findings, deciding_rules)
        accepted = len(_finding_ids(accepted_findings, deciding_rules))
        supporting_findings = [] if mapping_only else _finding_ids(open_findings, [r for r in supporting if r not in also])
        hard: list[str] = []
        soft: list[str] = []
        rule_limits: list[str] = []
        _section_gaps(signal, parameters, snapshot, ledger, hard, soft)
        _rule_gaps(signal, check_snapshot, provider_gaps, provider_partials, hard, soft, rule_limits)
        if provider == "gws" and AUDIT_SECTIONS[provider] in (signal.get("required_sections") or []):
            _gws_events(parameters, snapshot, span, window, as_of, tolerance, hard, soft, rule_limits)
        # Parts of the signal no active rule checks (Apps Script projects on the OAuth signal).
        soft.extend(str(code) for code in parameters.get("not_assessed_reasons") or [] if str(code) not in soft)
        if "subject_scoped" in hard and deciding:
            # One signed-in mailbox is not the tenant: its hit is kept as supporting evidence, never a tenant answer.
            supporting_findings, deciding = list(dict.fromkeys([*deciding, *supporting_findings])), []
        waived = [f"waived_findings:{accepted}"] if accepted else []
        limits = list(dict.fromkeys([*hard, *soft, *rule_limits, *waived, *STATIC_LIMITS.get(signal["id"], [])]))
        if deciding:
            status, reason = STATUS_FOUND, None
        elif hard:
            status, reason = STATUS_NOT_ASSESSED, hard[0]
        elif soft:
            status, reason = STATUS_PARTIAL, soft[0]
        else:
            status, reason = STATUS_CLEAR, None
        row = {
            "id": signal["id"],
            "provider": provider,
            "title": signal.get("title") or signal["id"],
            "wave": signal["wave"],
            "status": status,
            "reason": reason,
            "finding_count": len(deciding),
            "finding_ids": deciding[:MAX_LISTED_FINDINGS],
            "supporting_finding_ids": supporting_findings[:MAX_LISTED_FINDINGS],
            "limits": limits,
        }
        if accepted:
            row["accepted_finding_count"] = accepted
        if signal["id"] == "m365.partner_relationship" and (context := partners.context_rows(snapshot)):
            row["context_rows"] = context
        elif context := signal_context(signal["id"], dict(snapshot), now=as_of, window_days=window):
            row["context_rows"] = context
        rows.append(row)
    if all(row["reason"] == "collector_not_run" and not row.get("context_rows") for row in rows):
        return None
    counts = {key: sum(1 for row in rows if row["status"] == key) for key in STATUSES}
    return {"window_days": window, "audit_span": span, "counts": counts, "signals": rows}


def render_markdown_lines(block: Mapping[str, Any], *, inline: Callable[[Any], str]) -> list[str]:
    """Markdown lines for the block (shared by the report writer); empty when ``block`` is empty.

    Every value from the block goes through ``inline``, the report's shared escaping for untrusted text
    (``auditex.reporting.markdown_inline``): a saved block, a reason or a limit is never trusted Markdown.
    """
    rows = block.get("signals")
    signals = [row for row in rows if isinstance(row, Mapping)] if isinstance(rows, list) else []
    if not signals:
        return []
    counts = block.get("counts") if isinstance(block.get("counts"), Mapping) else {}
    tally = ", ".join(f"{label} {inline(counts.get(key, 0))}" for key, label in (
        ("found", "Found"), ("clear", "clear"), ("partial", "partial"), ("not_assessed", "not assessed")))
    lines = [
        "## Breach sweep",
        "",
        f"Window: {inline(block.get('window_days'))} days. {tally}. Partial and not assessed are not clear.",
        "",
    ]
    span = block.get("audit_span")
    if isinstance(span, Mapping):
        lines.extend([
            f"Audit log {'read' if span.get('complete') is True else 'requested, not read in full'}: "
            f"{inline(span.get('window_start'))} to {inline(span.get('window_end'))} "
            f"({inline(span.get('days'))} days).",
            "",
        ])
    for row in signals:
        details = []
        finding_count = row.get("finding_count")
        if type(finding_count) is int and finding_count > 0:
            details.append(f"{inline(finding_count)} finding(s)")
        if row.get("reason"):
            details.append(inline(row["reason"]))
        supporting = row.get("supporting_finding_ids")
        if isinstance(supporting, list) and supporting:
            details.append(f"{inline(len(supporting))} supporting finding(s) listed")
        lines.append(f"- {inline(row.get('id'))}: {inline(row.get('status'))}" + (f" ({', '.join(details)})" if details else ""))
        if accepted := row.get("accepted_finding_count"):
            lines[-1] += f"; {inline(accepted)} waived finding(s)"
        limits = row.get("limits")
        for limit in limits if isinstance(limits, list) else ():
            lines.append(f"  - limit: {inline(limit)}")
        context = row.get("context_rows")
        for entry in context if isinstance(context, list) else ():
            if isinstance(entry, Mapping):
                pointer = inline(entry.get("json_pointer"))
                if artifact := entry.get("artifact_path"):
                    pointer = f"{inline(artifact)}#{pointer}"
                lines.append(f"  - context ({pointer}): {inline(entry.get('message'))}")
    lines.append("")
    return lines
