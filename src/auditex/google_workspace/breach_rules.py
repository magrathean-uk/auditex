"""Google Workspace breach-sweep rules (wave 1): delegation clients, unregistered broad-scope apps, new super admins.

Each rule is a registered breach rule function (``azure_tenant_audit.breach.register``) that takes the normalised
snapshot plus ``now`` and ``window_days`` and returns finding rows. They read normalised sections only and never
call Google. A rule says nothing when its section is absent; the ``breach_sweep`` block reads the section and its
read state to report such a signal as not assessed, never as clear.

Domain-wide delegation clients have no list endpoint in the Admin SDK (inference), so the only evidence of one is
the Reports admin events ``AUTHORIZE_API_CLIENT_ACCESS`` and ``REMOVE_API_CLIENT_ACCESS``. A grant older than the
Reports retention (about six months) is invisible; the read state records the span actually read.
"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from azure_tenant_audit.breach import (
    register,
    register_context,
    register_coverage,
    signal_parameters,
)

from .collectors import BREACH_COVERAGE_TOLERANCE, token_authorize_row
from .security_senders import FROM_SECURITY_SENDER, gmail_filter_suppresses

TOKEN_SPREAD_SIGNAL = "gws.token_authorize_spread"
TOKEN_SPREAD_RULE = "google.breach_token_authorize_spread"
TOKEN_SECTION = "google_token_authorize_events"
GMAIL_SECURITY_RULE = "google.breach_filter_trashes_security_sender"
GMAIL_SECTION = "google_mailbox_settings"
GMAIL_COLLECTOR = "google_gmail_settings"
# The hygiene rules that answer ``gws.gmail_forwarding_filter``; none can fire without the tenant's own domains.
GMAIL_FORWARDING_RULES = (
    "google.gmail_external_forwarding",
    "google.gmail_filter_external_forwarding",
    "google.gmail_hidden_forwarding_filter",
)

# Scope URL fragments that make a delegated or unregistered client high risk: mail, Gmail settings, full Drive,
# Apps Script and admin scopes. Matched as parts of the scope URL, like the hygiene rule's list.
_MAIL_SCOPES = frozenset({"https://mail.google.com/", "https://mail.google.com"})
_BROAD_SCOPE_TERMS = (
    "/auth/gmail.",
    "/auth/script.",
    "/auth/admin.",
    "/auth/cloud-platform",
)
_FULL_DRIVE_SUFFIXES = ("/auth/drive", "/auth/drive.readonly")
# A delegation grant is high severity for these: mail, full Drive, Directory writes or cloud-platform.
_DWD_HIGH_TERMS = ("/auth/gmail.", "/auth/cloud-platform")
# Reports names the super admin role ``_SEED_ADMIN_ROLE`` in ASSIGN_ROLE events.
_SUPER_ADMIN_ROLE_NAMES = frozenset({"_seed_admin_role", "super admin", "super_admin"})


def _records(snapshot: dict[str, Any], section: str) -> list[dict[str, Any]]:
    payload = snapshot.get(section) or {}
    records = payload.get("records") if isinstance(payload, dict) else []
    return [item for item in records if isinstance(item, dict)] if isinstance(records, list) else []


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    # RFC 3339 allows a lower-case "t" and "z"; Google emits upper-case, so only the suffix is normalised.
    text = value[:-1] + "+00:00" if value[-1] in "Zz" else value
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _within(value: Any, now: datetime, window_days: int) -> bool:
    """``value`` falls in ``[now - window, now]``. An instant after ``now`` (the run's as-of) is outside, so a replay
    judged at an earlier as-of reads the same whatever happened later."""
    when = _parse_time(value)
    return when is not None and now - timedelta(days=window_days) <= when <= now


def _high_scope(scope: str) -> bool:
    text = scope.strip()
    return (
        text in _MAIL_SCOPES
        or any(term in text for term in _DWD_HIGH_TERMS)
        or text.endswith("/auth/drive")
        or ("/auth/admin.directory" in text and ".readonly" not in text)
    )


def _broad_scope(scope: str) -> bool:
    text = scope.strip()
    return text in _MAIL_SCOPES or any(term in text for term in _BROAD_SCOPE_TERMS) or text.endswith(_FULL_DRIVE_SUFFIXES)


def _removal_coverage_gap(snapshot: dict[str, Any], now: datetime) -> tuple[str | None, str | None]:
    """Why ``REMOVE_API_CLIENT_ACCESS`` events are not known to be read through ``now`` (``None`` when they are), and
    the end of the read (``window_end``), the instant any "not removed" claim is made as of."""
    states = [row for row in _records(snapshot, "google_breach_events") if row.get("kind") == "google_breach_events_read_state"]
    if not states:
        return "read_state_missing", None
    if len(states) > 1:
        return "read_state_malformed", None
    state = states[0]
    end = _parse_time(state.get("window_end"))
    # Events after ``now`` are ignored, so a read that ran past ``now`` is a claim as of ``now``.
    claim = min(end, now) if end is not None else None
    as_of = claim.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ") if claim is not None else None
    if state.get("removal_stream_complete") is not True:
        return "removal_stream_incomplete", as_of
    if end is None:
        return "read_window_missing", None
    if end < now - BREACH_COVERAGE_TOLERANCE:
        return "read_ended_before_evaluation", as_of
    return None, as_of


def dwd_client_authorized(snapshot: dict[str, Any], *, now: datetime, window_days: int) -> list[dict[str, Any]]:
    """An API client whose latest grant in force at ``now`` was authorised in the window.

    Only events up to ``now`` (the run's as-of) count, so a replay is stable whatever happened later. Per client the
    latest event decides: a removal ends the client; an authorisation is the grant in force, and its own scopes alone
    set the severity (Google replaces a client's scopes on reauthorisation, so a removed or replaced broad grant never
    inflates a later narrow one).

    "Not removed" is claimed (``current_grant_status`` ``active``) only when the ``REMOVE_API_CLIENT_ACCESS`` stream
    was read in full to within an hour of the evaluation time, and always as of the end of that read, or ``now`` when
    the read ran past it (``current_grant_status_as_of``): a removal after that instant is not seen.
    Otherwise the finding stands on the authorise event and the current status is ``not_assessed`` with the reason.
    """
    from . import findings as gws

    by_client: dict[str, list[dict[str, Any]]] = {}
    for event in _records(snapshot, "google_breach_events"):
        if event.get("event") in ("AUTHORIZE_API_CLIENT_ACCESS", "REMOVE_API_CLIENT_ACCESS") and event.get("client_id"):
            by_client.setdefault(str(event["client_id"]), []).append(event)
    out: list[dict[str, Any]] = []
    gap, read_end = _removal_coverage_gap(snapshot, now)
    for client_id, events in sorted(by_client.items()):
        # An authorisation at the same instant as a removal sorts last (a scope update can log both).
        timed = sorted(((when, event) for event in events if (when := _parse_time(event.get("event_time"))) and when <= now),
                       key=lambda pair: (pair[0], pair[1].get("event") == "AUTHORIZE_API_CLIENT_ACCESS"))
        if not timed or timed[-1][1]["event"] != "AUTHORIZE_API_CLIENT_ACCESS":
            continue  # never authorised by now in the read span, or the last word was a removal
        grant = timed[-1][1]
        if not _within(grant.get("event_time"), now, window_days):
            continue
        scopes = sorted({str(scope) for scope in grant.get("scopes") or []})
        high = any(_high_scope(scope) for scope in scopes)
        out.append(gws._finding(
            rule_id="google.breach_dwd_client_authorized",
            title="API client authorised for domain-wide delegation",
            severity="high" if high else "medium",
            category="persistence",
            collector="google_breach_events",
            section="google_breach_events",
            record=grant,
            description=(
                "An API client was granted domain-wide delegation in the breach window"
                + (f" and had not been removed as of {read_end}, the end of the audit read (or the as-of, if earlier). " if gap is None else
                   ". Whether it is still active is not assessed: the removal events were not read through the run. ")
                + "Delegation lets the client act as any user for the scopes granted and survives password resets."
            ),
            remediation=(
                "Confirm the client id belongs to an approved integration. Remove an unknown client under Security, "
                "Access and data control, API controls, Domain-wide delegation, and review its activity."
            ),
            returned_value={
                "client_id": client_id,
                "authorised_at": grant.get("event_time"),
                "scopes": scopes,
                "window_days": window_days,
                "current_grant_status": "active" if gap is None else "not_assessed",
                **({"current_grant_status_as_of": read_end} if gap is None else {}),
                **({"coverage_reason": gap} if gap else {}),
            },
            finding_id=f"google.breach_dwd_client_authorized:{client_id}",
            affected_objects=[client_id],
        ))
    return out


def unverified_app_broad_scope(snapshot: dict[str, Any], *, now: datetime, window_days: int) -> list[dict[str, Any]]:
    """An unregistered (anonymous) OAuth client holding mail, Drive, script or admin scopes, one finding per client."""
    from . import findings as gws

    by_client: dict[str, list[dict[str, Any]]] = {}
    for grant in _records(snapshot, "google_oauth_grants"):
        scopes = [str(scope) for scope in grant.get("scopes") or []]
        if grant.get("anonymous") is True and grant.get("client_id") and any(_broad_scope(scope) for scope in scopes):
            by_client.setdefault(str(grant["client_id"]), []).append(grant)
    out: list[dict[str, Any]] = []
    for client_id, grants in sorted(by_client.items()):
        scopes = sorted({str(scope) for grant in grants for scope in grant.get("scopes") or [] if _broad_scope(str(scope))})
        out.append(gws._finding(
            rule_id="google.breach_unverified_app_broad_scope",
            title="Unregistered OAuth client holds broad scopes",
            severity="high",
            category="persistence",
            collector="google_directory",
            section="google_oauth_grants",
            record=grants[0],
            description=(
                "An OAuth client that is not registered with Google holds mail, Drive, Apps Script or admin scopes "
                "for at least one user. Attackers use throwaway clients to keep access after a password reset."
            ),
            remediation="Review the client with the affected users, revoke the token if it is not approved, and block the client id.",
            returned_value={"client_id": client_id, "users": len(grants), "scopes": scopes},
            finding_id=f"google.breach_unverified_app_broad_scope:{client_id}",
            affected_objects=[client_id],
            extra_refs=[("google_oauth_grants", "google_directory", grant) for grant in grants[1:3]],
        ))
    return out


def _super_admin_grant(event: dict[str, Any]) -> bool:
    if event.get("event") == "GRANT_ADMIN_PRIVILEGE":
        return True
    return event.get("event") == "ASSIGN_ROLE" and str(event.get("role_name") or "").strip().lower() in _SUPER_ADMIN_ROLE_NAMES


_TimedGrant = tuple[datetime, dict[str, Any]]


def _super_admins(snapshot: dict[str, Any], now: datetime, window_days: int) -> list[tuple[dict[str, Any], list[_TimedGrant]]]:
    """Each current super admin with the in-window super admin grant events for the same address."""
    admins = [user for user in _records(snapshot, "google_users") if user.get("is_admin") is True]
    by_email = {str(user["primary_email"]).lower(): user for user in admins if user.get("primary_email")}
    grants: dict[str, list[_TimedGrant]] = {}
    cutoff = now - timedelta(days=window_days)
    for event in _records(snapshot, "google_breach_events"):
        email = str(event.get("user_email") or "").lower()
        if email in by_email and _super_admin_grant(event):
            when = _parse_time(event.get("event_time"))
            if when is not None and cutoff <= when <= now:
                grants.setdefault(email, []).append((when, event))
    return [(user, grants.get(str(user.get("primary_email") or "").lower(), [])) for user in admins]


def super_admin_recent(snapshot: dict[str, Any], *, now: datetime, window_days: int) -> list[dict[str, Any]]:
    """A current super admin whose account is new, or who was granted super admin, within the window.

    An admin whose ``creation_time`` cannot be read and who has no in-window grant is not judged here; the coverage
    check below reports the signal as not assessed (``creation_time_unreadable``), never clear.
    """
    from . import findings as gws

    out: list[dict[str, Any]] = []
    for user, events in _super_admins(snapshot, now, window_days):
        email = str(user.get("primary_email") or "").lower()
        created = _within(user.get("creation_time"), now, window_days)
        if not (created or events):
            continue
        # The normalised record key is based on stream order. Use event content to break equal-time ties.
        events.sort(key=lambda grant: (grant[0], grant[1]["event"], grant[1]["event_time"], str(grant[1].get("role_name") or "")),
                    reverse=True)
        recent = [event for _, event in events[:2]]
        reasons = (["account_created"] if created else []) + (["super_admin_granted"] if events else [])
        out.append(gws._finding(
            rule_id="google.breach_super_admin_recent",
            title="Super admin added in the breach window",
            severity="high",
            category="persistence",
            collector="google_directory",
            section="google_users",
            record=user,
            description=(
                "A current super admin account was created, or granted super admin, within the breach window. "
                "A new super admin is a common persistence step after an admin account is taken over."
            ),
            remediation="Confirm the account and the grant against change records; suspend and review an unexpected super admin.",
            returned_value={
                "user": user.get("primary_email"),
                "reasons": reasons,
                "created": user.get("creation_time") if created else None,
                "granted_at": recent[0]["event_time"] if recent else None,
                "window_days": window_days,
            },
            finding_id=f"google.breach_super_admin_recent:{user.get('id') or email}",
            extra_refs=[("google_breach_events", "google_breach_events", event) for event in recent],
        ))
    return out


SUPER_ADMIN_RULE = "google.breach_super_admin_recent"


def super_admin_coverage(
    snapshot: dict[str, Any], *, now: datetime, window_days: int,
) -> tuple[dict[str, str], dict[str, str]]:
    """Not assessed when a user row does not say whether the account is a super admin, or when a current super admin
    has no in-window grant and no readable creation time: whether the account is new cannot be told. The collector
    always asks Google for ``isAdmin`` and ``creationTime``, so an absent or unusable value is a read that failed.

    Partial when an in-window grant names an account that is no longer a super admin under that address (renamed,
    demoted or deleted): the rule judges current super admins only, so the grant itself was not judged."""
    if any(type(user.get("is_admin")) is not bool for user in _records(snapshot, "google_users")):
        return {SUPER_ADMIN_RULE: "admin_flag_unreadable"}, {}
    unreadable = any(
        not events and _parse_time(user.get("creation_time")) is None
        for user, events in _super_admins(snapshot, now, window_days)
    )
    return (
        {SUPER_ADMIN_RULE: "creation_time_unreadable"} if unreadable else {},
        {SUPER_ADMIN_RULE: "grant_target_not_current_admin"} if _unmatched_grants(snapshot, now, window_days) else {},
    )


def _unmatched_grants(snapshot: dict[str, Any], now: datetime, window_days: int) -> list[tuple[int, dict[str, Any]]]:
    """In-window super admin grants to an address that is no current super admin's, with their record positions."""
    admins = {
        str(user.get("primary_email") or "").lower()
        for user in _records(snapshot, "google_users") if user.get("is_admin") is True
    } - {""}
    section = snapshot.get("google_breach_events")
    rows = section.get("records") if isinstance(section, dict) else None
    return [
        (index, event) for index, event in enumerate(rows if isinstance(rows, list) else ())
        if isinstance(event, dict) and _super_admin_grant(event) and _within(event.get("event_time"), now, window_days)
        and str(event.get("user_email") or "").lower() not in admins
    ]


def super_admin_context(snapshot: dict[str, Any], *, now: datetime, window_days: int) -> list[dict[str, str]]:
    """Point to each unmatched grant without copying the account's address into the report."""
    return [
        {
            "artifact_path": "normalized/google_breach_events.json",
            "json_pointer": f"/records/{index}",
            "message": (
                f"super admin granted at {event['event_time']} to an address that matches no super admin this run read "
                "(renamed, demoted, deleted or not read); this record names the account"
            ),
        }
        for index, event in _unmatched_grants(snapshot, now, window_days)
    ]


register_coverage(super_admin_coverage, provider="gws")
register_context("gws.super_admin", super_admin_context)


def _token_read(
    snapshot: dict[str, Any], now: datetime, window_days: int,
) -> tuple[list[dict[str, Any]], str | None]:
    section = snapshot.get(TOKEN_SECTION)
    if not isinstance(section, dict) or not isinstance(rows := section.get("records"), list):
        return [], "token_authorise_section_absent"
    if any(not isinstance(row, dict) for row in rows):
        return [], "token_authorise_read_malformed"
    states = [row for row in rows if row.get("kind") == f"{TOKEN_SECTION}_read_state"]
    if len(states) != 1 or type(states[0].get("complete")) is not bool:
        return [], "token_authorise_read_malformed"
    state = states[0]
    start, end = _parse_time(state.get("window_start")), _parse_time(state.get("window_end"))
    if start is None or end is None or start >= end or end - start > timedelta(days=184):
        return [], "token_authorise_window_unreadable"
    activities = [row for row in rows if row.get("kind") == "google_token_authorize_event"]
    count = state.get("record_count")
    if type(count) is not int or count != len(activities) or len(rows) != count + 1:
        return [], "token_authorise_read_malformed"
    readable = []
    for row in activities:
        activity = token_authorize_row({key: row.get(key) for key in ("event_time", "client_id", "user_id", "scopes")})
        if activity is not None and start <= _parse_time(activity["event_time"]) <= end:
            readable.append(row)
    if not state["complete"] or len(readable) != count:
        return readable, "token_authorise_read_incomplete"
    if start > now - timedelta(days=window_days) or end < now - BREACH_COVERAGE_TOLERANCE:
        return readable, "token_authorise_window_short"
    return readable, None


def token_authorize_spread(snapshot: dict[str, Any], *, now: datetime, window_days: int) -> list[dict[str, Any]]:
    """One finding per non-allow-listed client with enough readable grants from distinct users."""
    from . import findings as gws

    events, gap = _token_read(snapshot, now, window_days)
    if not events:
        return []
    parameters = signal_parameters(TOKEN_SPREAD_SIGNAL)
    allow_list = frozenset(parameters["allowed_client_ids"])
    minimum = parameters["minimum_distinct_users"]
    clients: dict[str, list[dict[str, Any]]] = {}
    for event in events:
        client = event["client_id"]
        if client not in allow_list and _within(event["event_time"], now, window_days):
            clients.setdefault(client, []).append(event)
    out = []
    for client, grants in sorted(clients.items()):
        users = {grant["user_id"] for grant in grants}
        if len(users) < minimum:
            continue
        scopes = sorted({scope for grant in grants for scope in grant["scopes"]})
        out.append(gws._finding(
            rule_id=TOKEN_SPREAD_RULE,
            title="OAuth client authorised by multiple users in the breach window",
            severity="high" if any(_high_scope(scope) or "/auth/admin." in scope for scope in scopes) else "medium",
            category="persistence",
            collector=TOKEN_SECTION,
            section=TOKEN_SECTION,
            record=grants[0],
            description=(
                "A client outside the allow list was authorised by multiple users within the breach window."
                + (" The user count is a lower bound because the read did not cover the whole window." if gap else "")
            ),
            remediation="Confirm the client id and grants against approved integrations and investigate unexpected authorisations.",
            returned_value={"client_id": client, "users": len(users), "scopes": scopes, "window_days": window_days},
            finding_id=f"{TOKEN_SPREAD_RULE}:{client}",
            affected_objects=[client],
        ))
    return out


def token_authorize_coverage(
    snapshot: dict[str, Any], *, now: datetime, window_days: int,
) -> tuple[dict[str, str], dict[str, str]]:
    events, gap = _token_read(snapshot, now, window_days)
    if gap == "token_authorise_read_incomplete" and not events:
        # An incomplete read that returned nothing usable judged nothing; one with usable events is a lower bound.
        return {TOKEN_SPREAD_RULE: "activity_read_failed"}, {}
    if gap in ("token_authorise_read_incomplete", "token_authorise_window_short"):
        return {}, {TOKEN_SPREAD_RULE: gap}
    return ({TOKEN_SPREAD_RULE: gap} if gap else {}), {}


register_coverage(token_authorize_coverage, provider="gws")


def _gmail_filter_match(row: Any) -> bool | None:
    if (not isinstance(row, dict) or not isinstance(row.get("id"), str) or not row["id"].strip()
            or not isinstance(row.get("criteria"), dict)):
        return None
    suppresses = gmail_filter_suppresses(row.get("action"))
    if suppresses is not True:
        return suppresses
    sender = row.get(FROM_SECURITY_SENDER)
    return sender if type(sender) is bool else None


def filter_trashes_security_sender(snapshot: dict[str, Any], *, now: datetime, window_days: int) -> list[dict[str, Any]]:
    from . import findings as gws

    out = []
    for mailbox in _records(snapshot, GMAIL_SECTION):
        filters = mailbox.get("filters")
        if (mailbox.get("mail_service") or mailbox.get("mailbox_address") or mailbox.get("filters_error")
                or not isinstance(filters, list) or not isinstance(mailbox.get("id"), str) or not mailbox["id"]):
            continue
        for row in filters:
            if _gmail_filter_match(row) is not True:
                continue
            out.append(gws._finding(
                rule_id=GMAIL_SECURITY_RULE,
                title="Gmail filter suppresses mail from a security sender",
                severity="high",
                category="persistence",
                collector=GMAIL_COLLECTOR,
                section=GMAIL_SECTION,
                record=mailbox,
                description="A Gmail filter sends security mail to Trash or removes it from the inbox.",
                remediation="Review the filter with the mailbox owner and investigate unexpected rules that hide security mail.",
                returned_value={"filter_id": row["id"], FROM_SECURITY_SENDER: True},
                finding_id=f"{GMAIL_SECURITY_RULE}:{mailbox['id']}:{row['id']}",
            ))
    return out


def _inactive_mailboxes_not_read(snapshot: dict[str, Any]) -> int:
    """How many suspended or archived mailboxes were left unread: the live read's own count, else (a replay keeps no
    such count) the inactive Directory users with no mailbox row."""
    summary = snapshot.get("snapshot")
    skipped = summary.get("mailbox_settings_skipped_suspended") if isinstance(summary, dict) else None
    if type(skipped) is int and skipped > 0:
        return skipped
    read = {str(row.get("user_email") or "").lower() for row in _records(snapshot, GMAIL_SECTION)}
    return sum(
        1 for user in _records(snapshot, "google_users")
        if (user.get("suspended") or user.get("archived")) and str(user.get("primary_email") or "").lower() not in read
    )


def gmail_security_sender_coverage(
    snapshot: dict[str, Any], *, now: datetime, window_days: int,
) -> tuple[dict[str, str], dict[str, str]]:
    summary = snapshot.get("snapshot")
    scope = summary.get("subject_scope") if isinstance(summary, dict) else None
    if isinstance(scope, dict) and scope.get(GMAIL_COLLECTOR) == "admin":
        return {GMAIL_SECURITY_RULE: "subject_scoped"}, {}
    inactive = _inactive_mailboxes_not_read(snapshot)
    partials = {GMAIL_SECURITY_RULE: f"inactive_mailboxes_not_read:{inactive}"} if inactive else {}
    section = snapshot.get(GMAIL_SECTION)
    rows = section.get("records") if isinstance(section, dict) else None
    if GMAIL_SECTION not in snapshot or rows == []:
        # A tenant always has an administrator's account, so a run with no mailbox at all looked at nothing.
        return ({}, partials) if inactive else ({GMAIL_SECURITY_RULE: "no_mailbox_read"}, {})
    if not isinstance(rows, list):
        return {GMAIL_SECURITY_RULE: "gmail_security_filter_unreadable"}, {}
    for mailbox in rows:
        if not isinstance(mailbox, dict):
            return {GMAIL_SECURITY_RULE: "gmail_security_filter_unreadable"}, {}
        delegates_error = mailbox.get("delegates_error")
        if mailbox.get("user_email") == "me" or (
            isinstance(delegates_error, dict) and delegates_error.get("error_class") == "subject_scope"
        ):
            return {GMAIL_SECURITY_RULE: "subject_scoped"}, {}
        if mailbox.get("mail_service") == "not_enabled":
            continue
        filters = mailbox.get("filters")
        if (mailbox.get("filters_error") or mailbox.get("mailbox_address") or mailbox.get("mail_service")
                or not isinstance(filters, list) or any(_gmail_filter_match(row) is None for row in filters)):
            return {GMAIL_SECURITY_RULE: "gmail_security_filter_unreadable"}, {}
    return {}, partials


def _forwards_mail(mailbox: dict[str, Any]) -> bool:
    auto_forwarding, filters = mailbox.get("auto_forwarding"), mailbox.get("filters")
    if isinstance(auto_forwarding, dict) and auto_forwarding.get("enabled") and auto_forwarding.get("emailAddress"):
        return True
    actions = [row.get("action") for row in filters if isinstance(row, dict)] if isinstance(filters, list) else []
    return any(isinstance(action, dict) and action.get("forward") for action in actions)


def gmail_forwarding_coverage(
    snapshot: dict[str, Any], *, now: datetime, window_days: int,
) -> tuple[dict[str, str], dict[str, str]]:
    """Not assessed when no mailbox was read, or when mail is forwarded and no internal domain is known: whether the
    address is outside the tenant was then never judged. Partial when suspended or archived mailboxes were not read."""
    from . import findings as gws

    mailboxes, inactive = _records(snapshot, GMAIL_SECTION), _inactive_mailboxes_not_read(snapshot)
    if not mailboxes and not inactive:
        return dict.fromkeys(GMAIL_FORWARDING_RULES, "no_mailbox_read"), {}
    summary = snapshot.get("snapshot")
    domains, _ = gws._internal_domain_state(summary if isinstance(summary, dict) else {})
    gaps = {}
    if not domains and any(_forwards_mail(mailbox) for mailbox in mailboxes):
        gaps = dict.fromkeys(GMAIL_FORWARDING_RULES, "internal_domains_unknown")
    return gaps, dict.fromkeys(GMAIL_FORWARDING_RULES, f"inactive_mailboxes_not_read:{inactive}") if inactive else {}


register_coverage(gmail_security_sender_coverage, provider="gws")
register_coverage(gmail_forwarding_coverage, provider="gws")
for _rule in (dwd_client_authorized, unverified_app_broad_scope, super_admin_recent,
              token_authorize_spread, filter_trashes_security_sender):
    register(_rule, provider="gws")
