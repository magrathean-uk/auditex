"""Lists that were cut short are coverage gaps, never silent passes.

A collector that stops before the last row of a list (an explicit ``--top`` limit, a failed
page, a refused next-page link) records the cut on that list's coverage row. The row is
``partial``, so the collector is not complete and baseline rules that read the list report
``not_assessed`` instead of ``pass``. The same facts reach the normalized ``collection_gaps``
records and the ``truncated_lists`` of the manifest's ``coverage_gaps``.

Without ``--top`` a list is paged to its last row unless the identity user
safety ceiling is reached or a page cannot be read.
"""
from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import UTC, datetime
from typing import Any

from .dns_lookup import (
    DEFAULT_DOH_ENDPOINT,
    DNS_POSTURE_COLLECTORS,
    doh_resolver_display,
)

# These default workload enrichments may be unavailable without blocking the core audit.
# Their actual failed/partial rows and the run's partial coverage remain unchanged.
NON_FATAL_COLLECTORS = frozenset({"exchange_policy", "dns_posture"})


def collector_gap_reason(collector: str, error_class: Any, error: Any = None, *, doh_endpoint: Any = None) -> str | None:
    """Controlled customer text. The legacy error argument is ignored."""
    if collector in NON_FATAL_COLLECTORS and error_class == "collection_limit":
        return _COLLECTOR_FAILURE_REASON_TEXT["collection_limit"]
    if collector == "exchange_policy":
        if error_class == "ipps_session_not_opened":
            return SECTION_GAP_REASON_TEXT[REASON_IPPS_SESSION_NOT_OPENED]
        if error_class == "license_required":
            return _COLLECTOR_FAILURE_REASON_TEXT["license_required"]
        if error_class in {"command_not_found", "module_not_found", "toolchain_unavailable"}:
            return _COLLECTOR_FAILURE_REASON_TEXT[error_class]
        if error_class == "insufficient_permissions":  # only its one Graph read, the initial domain, gives this class
            return _COLLECTOR_FAILURE_REASON_TEXT["exchange_initial_domain_refused"]
        return _COLLECTOR_FAILURE_REASON_TEXT["exchange_policy_failed"]
    if collector in DNS_POSTURE_COLLECTORS and error_class == "dns_resolver_error":
        origin = doh_resolver_display(doh_endpoint)
        if origin and origin == doh_resolver_display(DEFAULT_DOH_ENDPOINT):
            resolver = f"the public Cloudflare DNS-over-HTTPS resolver at {origin}"
        else:
            resolver = f"the DNS-over-HTTPS resolver at {origin}" if origin else _UNNAMED_RESOLVER
        return _DNS_RESOLVER_REASON.format(resolver=resolver, collector=collector)
    if collector == "dns_posture":
        if error_class == "public_lookup_error":
            return _COLLECTOR_FAILURE_REASON_TEXT[error_class]
        return _COLLECTOR_FAILURE_REASON_TEXT["dns_posture_failed"]
    return None


# Error class of the coverage row for a list cut at the operator's row limit.
TRUNCATION_ERROR_CLASS = "collection_limit"

# Coverage rows of a read whose gap belongs to its own section alone carry this flag: the collector's status comes from
# its base reads, so a cut or refused section-scoped read does not make the collector partial (the rules that read the
# section say so themselves). Such a gap is still named: in the manifest, ``collection_gaps`` and the gates.
SECTION_SCOPED = "section_scoped"

# The Security & Compliance session (alert and DLP policies) opens only in app-only certificate mode; a run without it,
# or a connect that fails, names this reason on every read that needed the session.
REASON_IPPS_SESSION_NOT_OPENED = "ipps_session_not_opened"
IPPS_SKIP_TEXT = (
    "Not assessed: alert and DLP policies need a Security & Compliance session, which opens only with app-only "
    "certificate authentication (Exchange.ManageAsApp on Microsoft Exchange Online Protection and a read role such as "
    "Global Reader); no session was opened"
)
# The session opened but offers no DLP cmdlet: no DLP licence was detected (missing permissions look the same).
REASON_DLP_LICENCE_NOT_DETECTED = "dlp_licence_not_detected"
DLP_LICENCE_SKIP_TEXT = (
    "Not assessed: the Security & Compliance session offers no DLP cmdlet, so no DLP licence was detected "
    "(a missing DLP read role looks the same)"
)

REASON_TEAMS_TOKEN_UNAVAILABLE = "teams_token_unavailable"
REASON_TEAMS_POWERSHELL_NOT_SUPPORTED = "teams_powershell_not_supported"
# The operations of the retired CLI for Microsoft 365 are never run, so nothing is known about what they would read.
REASON_M365_CLI_NOT_USED = "m365_cli_not_used"
# A mail-enabled user that has no Exchange Online mailbox.
REASON_NO_MAILBOX = "no_mailbox"
# Graph does not serve the Conditional Access policy plans (beta, preview) to the tenant: there is nothing to measure, so the
# coverage row is a skip with this reason and no gap.
REASON_POLICY_PLANS_NOT_OFFERED = "policy_plans_not_offered"
# An inbox rule names the folder it moves mail to by an ID, and reading the folder needs a permission that is optional.
REASON_MAIL_FOLDER_PERMISSION = "mail_folder_permission_not_granted"
SECTION_GAP_REASON_TEXT = {
    REASON_IPPS_SESSION_NOT_OPENED: IPPS_SKIP_TEXT,
    REASON_DLP_LICENCE_NOT_DETECTED: DLP_LICENCE_SKIP_TEXT,
    REASON_TEAMS_TOKEN_UNAVAILABLE: "not collected: certificate token for the Teams admin API not available",
    REASON_TEAMS_POWERSHELL_NOT_SUPPORTED: "not collected: Teams PowerShell sessions are not supported",
    REASON_M365_CLI_NOT_USED: "not collected: the CLI for Microsoft 365 is no longer used, so this read was not made",
    REASON_MAIL_FOLDER_PERMISSION: (
        "the optional permission Mail.ReadBasic.All is not granted, so whether an inbox rule that moves mail to a folder hides it "
        "is not judged"
    ),
}


def is_expected_skip(row: Mapping[str, Any]) -> bool:
    """Whether a coverage row or section gap is a skip that leaves its collector's readiness as it is.

    A skipped section names its own reason, and its controls stay not assessed. Only a read that this version no longer
    makes at all counts against the collector: nothing else says that part of its evidence is never collected.
    """
    return row.get("status") == "skipped" and row.get("reason") != REASON_M365_CLI_NOT_USED

_UNNAMED_RESOLVER = "the DNS-over-HTTPS resolver (endpoint unknown)"
_DNS_RESOLVER_REASON = (
    "Not assessed: {resolver} could not answer or was unreachable; "
    "DNS records are unknown, not absent. Check resolver connectivity and rerun {collector}."
)


_COLLECTOR_FAILURE_REASON_TEXT = {
    "collection_limit": (
        "Not assessed: the policy input is incomplete because collection stopped at an operator or safety limit; "
        "see coverage for the affected list and limit."
    ),
    "license_required": "Not assessed: the Exchange policy read requires a licence that is unavailable to this tenant.",
    **dict.fromkeys(
        ("command_not_found", "module_not_found", "toolchain_unavailable"),
        "Not assessed: Exchange Online PowerShell is unavailable (pwsh, ExchangeOnlineManagement "
        "or the required cmdlet is missing). Install the tooling and rerun the selected collector.",
    ),
    "exchange_initial_domain_refused": (
        "Not assessed: Microsoft Graph refused to name the tenant's initial domain, without which no Exchange Online "
        "session opens. Grant the reader app Directory.Read.All with admin consent and rerun exchange_policy."
    ),
    "exchange_policy_failed": (
        "Not assessed: the Exchange Online policy read or session failed. Check Exchange.ManageAsApp "
        "admin consent and Global Reader on the service principal for app-only access. "
        "Interactive, delegated and access-token authentication cannot open an Exchange Online policy session; "
        "use app authentication or deselect exchange_policy."
    ),
    "public_lookup_error": "Not assessed: the verified domain's MTA-STS or public OpenID discovery HTTPS read failed.",
    "dns_posture_failed": (
        "Not assessed: DNS posture could not be collected. Check the same-run Exchange accepted-domain read "
        "or Graph verified Email domains, access to Graph verified domains for posture checks, "
        "and public DNS/HTTPS connectivity, then rerun dns_posture."
    ),
}

# Why a list stopped before its last row. These strings are part of the output contract.
REASON_OPERATOR_LIMIT = "operator_limit"
REASON_PAGINATION_FAILED = "pagination_failed"
REASON_NEXT_LINK_REFUSED = "next_link_refused"
# A response carried an @odata.nextLink the collector did not follow, including at a safety row ceiling.
REASON_PAGINATION_NOT_FOLLOWED = "pagination_not_followed"
# A collector bounds how many objects it expands (members, owners, relationships); it hit that bound.
REASON_FANOUT_LIMIT = "fanout_limit"
# A derived result was built from a list that was itself cut short.
REASON_INPUT_LIMITED = "input_limited"
REASON_UNKNOWN = "unknown"
# A section-scoped read that was refused or failed (no list was cut): the section has no rows to judge.
REASON_READ_FAILED = "read_failed"
# A read the service answered with HTTP 404 (``resource_not_found``): the endpoint is not served to this tenant or
# API version, so there is nothing to judge and an empty list must not be assumed.
REASON_ENDPOINT_UNAVAILABLE = "endpoint_unavailable"
TRUNCATION_REASONS = (
    REASON_OPERATOR_LIMIT,
    REASON_PAGINATION_FAILED,
    REASON_NEXT_LINK_REFUSED,
    REASON_PAGINATION_NOT_FOLLOWED,
    REASON_FANOUT_LIMIT,
    REASON_INPUT_LIMITED,
    REASON_UNKNOWN,
)

COLLECTION_GAP_SECTION = "collection_gaps"
# A list a collector reads as a sample by design (the newest events of a log) and that was cut at that bound.
# It is not a gap, but a rule whose "nothing found" reads that list cannot call its absence of a finding a pass.
BOUNDED_SAMPLE_SECTION = "bounded_samples"
BOUNDED_SAMPLE_GAP_PREFIX = "bounded_sample"
# An event log read only between ``--since`` and ``--until`` is a sample too: its section names the window.
TIME_WINDOW_KEY = "time_window"
TIME_WINDOW_GAP_PREFIX = "time_window_limited"
# Rules that read an event log: rule id -> (collector, list). A finding raised from the sample is real evidence and
# still fails the rule; with no finding the rule is not_assessed, because older events were never read.
SAMPLE_JUDGED_RULES: dict[str, tuple[str, str]] = {
    "security.risky_signin": ("security", "signIns"),
    "security.privilege_change_event": ("security", "directoryAudits"),
    # The Drive crawl reads the first files the delegated admin can list (500 by default): a file past the bound was
    # never checked for an anyone-with-the-link share.
    "google.drive_anyone_with_link": ("google_drive_posture", "driveFiles"),
    "google.drive_public_discoverable": ("google_drive_posture", "driveFiles"),
    # The Google report logs keep their newest events (500 per log): an older event may have left the sample.
    "google.login_suspicious_event": ("google_reports", "loginActivities"),
    "google.admin_privilege_event": ("google_reports", "adminActivities"),
}

_SAMPLE_ONLY: ContextVar[bool] = ContextVar("auditex_sample_only", default=False)


@contextmanager
def sample_only() -> Iterator[None]:
    """Mark row limits as an intentional sample while capability probes and preflights run.

    A probe asks whether a list can be read, not whether it is complete, so a limit hit inside
    this block is not a coverage gap.
    """
    token = _SAMPLE_ONLY.set(True)
    try:
        yield
    finally:
        _SAMPLE_ONLY.reset(token)


def sampling() -> bool:
    return _SAMPLE_ONLY.get()


def truncation_message(list_name: str, rows: int, reason: str, limit: int | None) -> str:
    if reason == REASON_OPERATOR_LIMIT:
        suffix = f" ({limit})" if limit else ""
        return (
            f"{list_name}: collection stopped at {rows} rows because of the operator row limit{suffix}; "
            "the list is incomplete."
        )
    if reason == REASON_NEXT_LINK_REFUSED:
        return f"{list_name}: paging stopped after {rows} rows because the next-page link was refused; the list is incomplete."
    if reason == REASON_PAGINATION_FAILED:
        return f"{list_name}: paging stopped after {rows} rows because a later page could not be read; the list is incomplete."
    if reason == REASON_PAGINATION_NOT_FOLLOWED:
        if limit is not None:
            return (
                f"{list_name}: collection stopped because the collector's safety cap of "
                f"{limit} rows was hit; the list is incomplete."
            )
        return (
            f"{list_name}: the response carried a next-page link that was not followed after {rows} rows; "
            "the list is incomplete."
        )
    return f"{list_name}: collection stopped after {rows} rows; the list is incomplete."


# Per-object reads (site permissions, policy assignments, team channels, service principal links)
# expand only this many objects; the rest are a fan-out gap, not a sample the run may call complete.
FANOUT_OBJECT_LIMIT = 10


def fanout_gap_row(
    collector: str,
    name: str,
    *,
    total: int,
    expanded: int,
    limit: int = FANOUT_OBJECT_LIMIT,
    scope: str,
) -> dict[str, Any]:
    """A derived coverage row for a per-object fan-out that expanded only the first ``limit`` objects."""
    return {
        "collector": collector,
        "type": "derived",
        "name": name,
        "status": "partial",
        "item_count": 0,
        "rows_collected": expanded,
        "error_class": TRUNCATION_ERROR_CLASS,
        "error": f"{scope}: only the first {expanded} of {total} were expanded (fan-out limit {limit}); the rest were not read.",
        "collection_truncated": True,
        "truncation_reason": REASON_FANOUT_LIMIT,
        "fanout_limit": limit,
        "fanout_total": total,
    }


def section_total(section: Any, rows: list[Any]) -> int:
    """How many rows a list read collected: its ``item_count``, which counts the rows streamed to chunk files.

    ``rows`` is the inline sample (the first 20 rows of a chunked list), so its length is only the answer for a list
    that was kept whole.
    """
    count = section.get("item_count") if isinstance(section, Mapping) else None
    if isinstance(count, int) and not isinstance(count, bool) and count >= len(rows):
        return count
    return len(rows)


def section_was_cut(section: Any) -> bool:
    """Whether a raw section's list was cut short.

    ``collection_truncated`` is exact: the collector knew whether the list continued. Sections
    that only say a limit was reached (older bundles) may have ended exactly there, and still count.
    """
    if not isinstance(section, Mapping):
        return False
    truncated = section.get("collection_truncated")
    if isinstance(truncated, bool):
        return truncated
    return bool(section.get("collection_limit_reached"))


def latest_coverage(rows: Iterable[Any]) -> list[dict[str, Any]]:
    """A resumed endpoint replaces its earlier observation."""
    latest: dict[tuple[str, str, str], dict[str, Any]] = {}
    for row in rows:
        if isinstance(row, Mapping):
            key = (
                str(row.get("collector") or ""),
                str(row.get("name") or ""),
                str(row.get("endpoint") or row.get("command") or ""),
            )
            latest[key] = dict(row)
    return list(latest.values())


def _row_count(row: Mapping[str, Any]) -> int:
    # A derived fan-out row has no rows of its own; it states how many objects were expanded.
    for key in ("rows_collected", "item_count"):
        count = row.get(key)
        if isinstance(count, int) and not isinstance(count, bool) and count >= 0:
            return count
    return 0


def _limit(row: Mapping[str, Any]) -> int | None:
    limit = row.get("result_limit")
    return limit if isinstance(limit, int) and not isinstance(limit, bool) and limit > 0 else None


def list_truncations(coverage_rows: Iterable[Any], *, require_reason: bool = False) -> list[dict[str, Any]]:
    """One record per list that was cut short: the list, the rows collected and the reason.

    ``require_reason`` keeps only rows that name why they were cut. Bundles from before gaps were
    recorded flagged ``collection_truncated`` on an ``ok`` row with no reason; they stay valid.

    A section-scoped row is left out whatever it flags: its cut does not make the collector partial, so it is not a
    truncation of the collector (see :func:`section_gap_records`, which names it as a section gap instead).
    """
    records: list[dict[str, Any]] = []
    for row in latest_coverage(coverage_rows):
        if row.get("collection_truncated") is not True or row.get(SECTION_SCOPED) is True:
            continue
        if require_reason and not row.get("truncation_reason"):
            continue
        limit = _limit(row)
        reason = str(row.get("truncation_reason") or (REASON_OPERATOR_LIMIT if limit else REASON_UNKNOWN))
        record: dict[str, Any] = {
            "collector": str(row.get("collector") or ""),
            "list": str(row.get("name") or ""),
            "rows_collected": _row_count(row),
            "reason": reason,
        }
        if row.get("endpoint"):
            record["endpoint"] = str(row["endpoint"])
        if limit is not None:
            record["result_limit"] = limit
        records.append(record)
    return sorted(records, key=lambda item: (item["collector"], item["list"], item.get("endpoint", "")))


def section_name(name: str) -> str:
    """The section a coverage row belongs to: a derived ``<section>Fanout`` row restates its section, and a read of one
    object (``mailFolders:<user>``) is part of the section it is named for."""
    name = name.partition(":")[0]
    return name[: -len("Fanout")] if name.endswith("Fanout") and len(name) > len("Fanout") else name


def section_gap_records(coverage_rows: Iterable[Any]) -> list[dict[str, Any]]:
    """One record per section whose section-scoped read did not finish: cut, refused or skipped.

    ``section_scoped`` coverage rows (the Defender state, the Intune policy assignments, the beta update profiles) keep
    the collector ``ok``. Their gap is real all the same, so it is listed here for the manifest's ``coverage_gaps``, the
    normalized ``collection_gaps``, the handoff limitations and the gates. The aggregate row of a read and its derived
    ``<section>Fanout`` row are one section gap: ``status`` is ``failed`` when the read itself (a row that is not derived)
    failed, ``skipped`` when all its rows were skipped, else ``partial``. ``reason`` is the truncation or explicit skip
    reason, or ``read_failed`` when neither is recorded. A list that Graph does not offer to the tenant is no gap: nothing
    was left unread.
    """
    groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for row in latest_coverage(coverage_rows):
        if row.get(SECTION_SCOPED) is not True or row.get("status") == "ok" or row.get("reason") == REASON_POLICY_PLANS_NOT_OFFERED:
            continue
        collector = str(row.get("collector") or "")
        section = section_name(str(row.get("name") or ""))
        if collector and section:
            groups.setdefault((collector, section), []).append(row)
    records: list[dict[str, Any]] = []
    for (collector, section), rows in sorted(groups.items()):
        reasons = [str(row.get("truncation_reason") or row["reason"]) for row in rows
                   if row.get("truncation_reason") or row.get("reason")]
        classes = sorted({str(row["error_class"]) for row in rows if row.get("error_class") and row.get("error_class") != TRUNCATION_ERROR_CLASS})
        record: dict[str, Any] = {
            "collector": collector,
            "section": section,
            "status": ("skipped" if all(row.get("status") == "skipped" for row in rows) else
                       "failed" if any(row.get("type") != "derived" and row.get("status") == "failed" for row in rows) else "partial"),
            "reason": reasons[0] if reasons else REASON_READ_FAILED,
            "rows_collected": max(_row_count(row) for row in rows),
        }
        if classes:
            record["error_classes"] = classes
        total = next((row["fanout_total"] for row in rows if isinstance(row.get("fanout_total"), int)), None)
        if total is not None:
            record["fanout_total"] = total
        records.append(record)
    return records


def section_gap_summary(records: Iterable[Mapping[str, Any]]) -> str:
    """Name every operation, sharing repeated status and reason text per collector."""
    groups: dict[tuple[str, str, str], list[str]] = {}
    for item in records:
        key = (item["collector"], item["status"], item["reason"])
        groups.setdefault(key, []).append(f"{item['collector']}.{item['section']}")
    return ", ".join(
        f"{', '.join(operations)} ({status}, {SECTION_GAP_REASON_TEXT.get(reason, reason)})"
        for (_collector, status, reason), operations in groups.items()
    )


# Operations whose refused or failed read is named in ``collection_gaps`` although no list was cut. Unlike a section-scoped
# read, a failure here still makes the collector ``partial`` (the coverage ledger reads ``blocked_permission`` for a refused
# scope), and the gap says which operation to look at and why: ``endpoint_unavailable`` for an HTTP 404 (or Graph's HTTP 400
# "Resource not found for the segment", its answer for a resource the API version does not serve), else ``read_failed``.
# The PIM role policy reads (the ``privileged_roles`` artefact is built from them) are named here.
REFUSAL_GAP_OPERATIONS: Mapping[str, frozenset[str]] = {
    "identity_governance": frozenset({"roleManagementPolicyAssignments", "roleManagementPolicyRules"}),
}
_NOT_FOUND_ERROR_CLASS = "resource_not_found"
# Graph answers a URL segment it does not serve (a resource that is not in this API version) with HTTP 400 and this text.
_SEGMENT_NOT_FOUND = "resource not found for the segment"


def refusal_gap_records(
    coverage_rows: Iterable[Any], collector_payloads: Mapping[str, Any] | None = None
) -> list[dict[str, Any]]:
    """One record per refused/failed named read, including the non-fatal Exchange/DNS workload reads.

    A read that was cut short is listed by :func:`list_truncations` already and is left out here, as is any read that was
    marked section-scoped (:func:`section_gap_records` names it). A raw section that carries an ``error`` and has no
    coverage row (a resumed or offline bundle) is named too.
    """
    records: dict[tuple[str, str], dict[str, Any]] = {}

    def add(collector: str, operation: str, status: str, row: Mapping[str, Any], rows: int) -> None:
        error_class = row.get("error_class")
        classes = sorted({str(error_class)}) if error_class else []
        unavailable = classes == [_NOT_FOUND_ERROR_CLASS] or _SEGMENT_NOT_FOUND in str(row.get("error") or "").lower()
        records[(collector, operation)] = {
            "collector": collector,
            "list": operation,
            "rows_collected": rows,
            "reason": REASON_ENDPOINT_UNAVAILABLE if unavailable else REASON_READ_FAILED,
            "status": status,
            **({"error_classes": classes} if classes else {}),
            **({"customer_reason": collector_gap_reason(collector, error_class, doh_endpoint=row.get("doh_endpoint"))}
               if collector in NON_FATAL_COLLECTORS else {}),
        }

    for row in latest_coverage(coverage_rows):
        collector, operation = str(row.get("collector") or ""), str(row.get("name") or "")
        named_read = collector in NON_FATAL_COLLECTORS or operation in REFUSAL_GAP_OPERATIONS.get(collector, ())
        if not named_read or row.get("status") not in {"failed", "partial"}:
            continue
        if row.get("collection_truncated") is True or row.get(SECTION_SCOPED) is True:
            continue
        add(collector, operation, "failed" if row.get("status") == "failed" else "partial", row, _row_count(row))
    for collector, payload in sorted((collector_payloads or {}).items()):
        if not isinstance(payload, Mapping):
            continue
        for operation in sorted(REFUSAL_GAP_OPERATIONS.get(str(collector), ())):
            section = payload.get(operation)
            if (str(collector), operation) in records or not isinstance(section, Mapping):
                continue
            if section.get("error") or section.get("error_class"):
                add(str(collector), operation, "failed", section, 0)
    return sorted(records.values(), key=lambda item: (item["collector"], item["list"]))


def truncations_from_payloads(
    collector_payloads: Mapping[str, Any],
    known: Iterable[Mapping[str, Any]] = (),
) -> list[dict[str, Any]]:
    """Truncations flagged on raw sections that no coverage row accounted for (offline and resumed runs)."""
    seen = {(item["collector"], item["list"]) for item in known}
    records: list[dict[str, Any]] = []
    for collector, payload in sorted(collector_payloads.items()):
        if not isinstance(payload, Mapping):
            continue
        for name, section in sorted(payload.items()):
            if not isinstance(section, Mapping) or section.get("collection_truncated") is not True:
                continue
            # A fan-out wrapper restates its own coverage row (privilegedGroupFanout and the like), unless its
            # gap is scoped to the section: those coverage rows do not flag the cut, so the section does.
            fanout = section.get("fanout")
            restated = isinstance(fanout, Mapping) and not fanout.get("scoped_gap")
            if restated or (str(collector), str(name)) in seen:
                continue
            value = section.get("value")
            count = section.get("item_count")
            rows = count if isinstance(count, int) and not isinstance(count, bool) and count >= 0 else (
                len(value) if isinstance(value, list) else 0
            )
            limit = section.get("result_limit")
            record: dict[str, Any] = {
                "collector": str(collector),
                "list": str(name),
                "rows_collected": rows,
                "reason": str(section.get("truncation_reason") or REASON_UNKNOWN),
            }
            if isinstance(limit, int) and not isinstance(limit, bool) and limit > 0:
                record["result_limit"] = limit
            records.append(record)
    return records


def collection_gap_records(truncations: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Normalized ``collection_gaps`` records, sourced from ``collector.list``.

    A gap that names its endpoint (one object's cut fan-out read) adds it to the id and key, so two cut reads of the
    same list stay two records; ``source`` stays ``collector.list`` for the rules and baselines that match on it.
    """
    records: list[dict[str, Any]] = []
    for item in truncations:
        source = f"{item['collector']}.{item['list']}"
        endpoint = item.get("endpoint")
        identity = f"{source}:{endpoint}" if isinstance(endpoint, str) and endpoint else source
        record = {
            "kind": "collection_gap",
            "source": source,
            "id": identity,
            "key": f"collection_gap:{identity}",
            **{key: value for key, value in item.items() if value not in (None, "")},
        }
        records.append(record)
    return records


def truncation_summary(truncations: Iterable[Mapping[str, Any]]) -> str:
    parts = [
        f"{item['collector']}.{item['list']} ({item['rows_collected']} rows, {item['reason']})"
        for item in truncations
    ]
    return ", ".join(parts)


def _event_time(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def event_span(values: Iterable[Any]) -> dict[str, str]:
    """The oldest and newest of ``values`` (ISO timestamps) as given, or ``{}`` when none parse."""
    dated = [(parsed, value) for value in values if (parsed := _event_time(value)) is not None]
    if not dated:
        return {}
    return {"oldest": min(dated, key=lambda item: item[0])[1], "newest": max(dated, key=lambda item: item[0])[1]}


def bounded_sample_records(
    coverage_rows: Iterable[Any],
    collector_payloads: Mapping[str, Any],
    spans: Mapping[tuple[str, str], Mapping[str, str]] | None = None,
) -> list[dict[str, Any]]:
    """Normalized ``bounded_samples`` records: lists cut at a bound the collector chose, from rows and raw sections.

    A coverage row or raw section carries ``bounded_sample`` only when the list really continued past the bound.
    The raw section is read too, so offline and resumed bundles that have no coverage row behave the same.
    ``spans`` gives the oldest and newest event time of the rows kept, per (collector, list).
    """
    found: dict[tuple[str, str], dict[str, Any]] = {}
    for row in latest_coverage(coverage_rows):
        if row.get("bounded_sample") is True:
            key = (str(row.get("collector") or ""), str(row.get("name") or ""))
            limit = _limit(row)
            found[key] = {"rows_collected": _row_count(row), **({"sample_limit": limit} if limit is not None else {})}
    for collector, payload in sorted(collector_payloads.items()):
        if not isinstance(payload, Mapping):
            continue
        for name, section in sorted(payload.items()):
            if isinstance(section, Mapping) and section.get("bounded_sample") is True and (str(collector), str(name)) not in found:
                value = section.get("value")
                count = section.get("item_count")
                rows = count if isinstance(count, int) and not isinstance(count, bool) and count >= 0 else (
                    len(value) if isinstance(value, list) else 0
                )
                limit = _limit(section)
                found[(str(collector), str(name))] = {
                    "rows_collected": rows,
                    **({"sample_limit": limit} if limit is not None else {}),
                }
    records: list[dict[str, Any]] = []
    for (collector, name), detail in sorted(found.items()):
        source = f"{collector}.{name}"
        record: dict[str, Any] = {
            "kind": "bounded_sample",
            "source": source,
            "id": source,
            "key": f"bounded_sample:{source}",
            "collector": collector,
            "list": name,
            **detail,
        }
        record.update((spans or {}).get((collector, name)) or {})
        records.append(record)
    for collector, payload in sorted(collector_payloads.items()):
        for name, section in sorted(payload.items()) if isinstance(payload, Mapping) else ():
            window = section.get(TIME_WINDOW_KEY) if isinstance(section, Mapping) else None
            if not isinstance(window, Mapping):
                continue
            source = f"{collector}.{name}"
            value, count = section.get("value"), section.get("item_count")
            records.append({
                "kind": TIME_WINDOW_KEY,
                "source": source,
                "id": source,
                "key": f"{TIME_WINDOW_KEY}:{source}",
                "collector": str(collector),
                "list": str(name),
                "rows_collected": count if type(count) is int else len(value) if isinstance(value, list) else 0,
                "since": window.get("since"),
                "until": window.get("until"),
            })
    return records


def bounded_sample_gap(rule_id: str, snapshot: Mapping[str, Any] | None) -> str | None:
    """Why ``rule_id`` cannot read "nothing found" from the event log it judges, or ``None``: the log was cut at the
    sample bound (``bounded_sample:<collector>.<list>``) or read only over a given window (``time_window_limited:...``).
    """
    target = SAMPLE_JUDGED_RULES.get(rule_id)
    if target is None or not isinstance(snapshot, Mapping):
        return None
    section = snapshot.get(BOUNDED_SAMPLE_SECTION)
    rows = section.get("records") if isinstance(section, Mapping) else None
    for record in rows if isinstance(rows, list) else []:
        if isinstance(record, Mapping) and (record.get("collector"), record.get("list")) == target:
            windowed = record.get("kind") == TIME_WINDOW_KEY
            return f"{TIME_WINDOW_GAP_PREFIX if windowed else BOUNDED_SAMPLE_GAP_PREFIX}:{target[0]}.{target[1]}"
    return None
