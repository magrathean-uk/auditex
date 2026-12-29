from __future__ import annotations

import json
import re
import time
from collections.abc import Callable
from copy import copy
from datetime import UTC, datetime, timedelta
from fractions import Fraction
from functools import lru_cache
from typing import Any, Literal

from azure_tenant_audit.breach import window_days
from azure_tenant_audit.collection_gaps import (
    REASON_OPERATOR_LIMIT,
    REASON_PAGINATION_FAILED,
    REASON_PAGINATION_NOT_FOLLOWED,
    REASON_UNKNOWN,
    TIME_WINDOW_KEY,
    fanout_gap_row,
    section_was_cut,
)
from azure_tenant_audit.collectors.base import (
    CollectorResult,
    context_limit,
    record_truncation,
)
from azure_tenant_audit.data_minimisation import (
    POLICY_SETTING_TYPE,
    POLICY_TYPE_ALLOWED,
    POLICY_TYPES,
    TWO_STEP_SETTING_PREFIX,
    UNREADABLE_MAILBOX,
    finite_policy_number,
    gmail_mailbox_identifier,
    minimise_policy_section,
    minimise_policy_settings,
    minimise_policy_value,
    policy_is_unrecognised,
    policy_target,
    policy_value_schema,
)
from azure_tenant_audit.dns_lookup import (
    DNS_POSTURE_COLLECTORS,
    DnsAnswer,
    DohClient,
    DohError,
    collect_domain_posture,
    dmarc_with_tree_walk,
    doh_resolver_display,
    resolve_doh_endpoint,
    safe_resolver_diagnostic,
    unknown_posture,
)
from azure_tenant_audit.exposure_lookup import is_safe_domain_name
from azure_tenant_audit.google_policy_schema import TWO_STEP_VALUE_FIELDS
from azure_tenant_audit.offline_replay import OFFLINE_ROW_TYPE
from azure_tenant_audit.value_rules.gws.catalogue import catalogue
from azure_tenant_audit.value_rules.gws.events import _categories, _time

from .auth import INBOUND_SSO_SCOPE, POLICIES_SCOPE
from .client import (
    BREACH_ADMIN_EVENTS,
    GMAIL_NOT_APPLICABLE_REASON,
    POLICY_MALFORMED_ERROR_CLASS,
    SCUBA_ADMIN_EVENTS,
    CollectedRows,
    PolicyReadError,
    classify_google_error,
    classify_page_error,
    gmail_mail_service_not_enabled,
    gmail_settings_status,
    is_token_refusal,
    minimise_gmail_settings,
    policy_malformed_error,
    token_authorize_vocabulary,
    unreadable_rows_error,
)
from .customer_id import (
    WITHHELD,
    CustomerIds,
    valid_activity_id,
    withheld_coverage_row,
)
from .drive_scope import (
    DOMAIN_SCOPE,
    DOMAIN_SCOPE_NOTE,
    SHARED_DRIVES_SCOPE,
    SHARED_DRIVES_SCOPE_NOTE,
    read_tenant_domains,
)
from .identity import identity_key

AuditLogger = Callable[[str, str, dict[str, Any] | None], None]


# Rows kept per event log or file crawl when the operator sets no row limit: a sample by design,
# since an unbounded read of a large domain's audit events or Drive files is not practical.
# Narrow the logs with --since/--until. An explicit --top below this is recorded as a coverage gap.
STREAM_SAMPLE_LIMIT = 500

# Subject scope of a collector's evidence, recorded as ``subject_scoped`` on its coverage rows,
# capability row and findings so evidence is never read as tenant-wide when it is not.
#   "admin": every call acts as the one delegated admin (or the signed-in user), so the data is what
#            that subject can see. Drive files and calendar ACLs have no cheap tenant-wide read in the
#            Admin SDK, so they stay admin-scoped and say so.
#   "user":  every user's own settings were read by acting as that user (domain-wide delegation).
SUBJECT_SCOPE_ADMIN = "admin"
SUBJECT_SCOPE_USER = "user"
SUBJECT_SCOPED_COLLECTORS: dict[str, str] = {
    "google_drive_posture": SUBJECT_SCOPE_ADMIN,
    "google_calendar_posture": SUBJECT_SCOPE_ADMIN,
}

# Mailboxes read per run when the operator sets no ``--top``. Each is eight settings calls plus a
# delegated token, so an unbounded default would be 160,000 calls for 20,000 users. A domain larger
# than this records a fan-out coverage gap; ``--top`` above the user count raises the bound.
MAILBOX_FANOUT_LIMIT = 500

# Users whose OAuth grants are read per run without ``--oauth-user-limit``: one call each, one after another, so about
# 50 minutes at 150 ms a call. A larger domain records a fan-out coverage gap instead of outlasting the time limit of
# whatever started the run.
OAUTH_GRANT_USER_LIMIT = 20_000

# Objects in a row that fail alike before a one-call-per-object read stops (see ``_RepeatedFailure``).
REPEATED_FAILURE_LIMIT = 10


class _RepeatedFailure:
    """When to stop a read that makes one call per object: the last ``REPEATED_FAILURE_LIMIT`` objects failed with the
    same error class and either none was read before them, or the service is down or limits the rate. Once an object was
    read, a refusal is about the objects refused, however many follow each other."""

    def __init__(self) -> None:
        self.error_class = ""
        self.count = 0
        self.read = 0

    def stop(self, row: dict[str, Any] | None) -> bool:
        """Count one object's coverage row and say whether the objects after it are left unread."""
        if not isinstance(row, dict) or row.get("status") != "failed":
            self.read += 1
            self.count = 0
            return False
        error_class = str(row.get("error_class") or "client_error")
        self.count = self.count + 1 if error_class == self.error_class else 1
        self.error_class = error_class
        return self.count >= REPEATED_FAILURE_LIMIT and (
            not self.read or error_class in {"rate_limited", "google_transient"}
        )

    def record(
        self, coverage: list[dict[str, Any]], collector: str, name: str, *, total: int, attempted: int, scope: str,
    ) -> None:
        """One fan-out gap row for the objects left unread, with the error that stopped the read. It replaces the row
        of a limit on the same read."""
        if attempted >= total:
            return
        coverage[:] = [row for row in coverage if row.get("name") != name]
        row = fanout_gap_row(collector, name, total=total, expanded=attempted, limit=attempted, scope=scope)
        row.update(
            rows_collected=self.read,
            error_class=self.error_class,
            error=(
                f"{scope}: stopped because {self.count} reads in a row failed ({self.error_class}); "
                f"{total - attempted} of {total} were not tried."
            ),
        )
        coverage.append(row)


def _context_limit(context: dict[str, Any]) -> int | None:
    """The operator's row limit; without one every directory list is paged to its last row."""
    return context_limit(context)


def _stream_limit(top: int | None) -> tuple[int, bool]:
    """Limit for an event log or file crawl, and whether it is the built-in sample bound.

    The sample bound is a ceiling: ``--top`` at or above it does not raise it (as on Microsoft 365),
    so only a ``--top`` below it is an operator limit whose cut is a coverage gap.
    """
    if not top:
        return STREAM_SAMPLE_LIMIT, True
    return min(top, STREAM_SAMPLE_LIMIT), top >= STREAM_SAMPLE_LIMIT


def _coverage(
    collector: str,
    name: str,
    *,
    status: str,
    item_count: int,
    duration_ms: float,
    surface_type: str = "google",
    endpoint: str | None = None,
    error_class: str | None = None,
    error: str | None = None,
    subject_scoped: str | None = None,
) -> dict[str, Any]:
    row = {
        "collector": collector,
        "type": surface_type,
        "name": name,
        "endpoint": endpoint or name,
        "status": status,
        "item_count": item_count,
        "duration_ms": duration_ms,
    }
    if error_class:
        row["error_class"] = error_class
    if error:
        row["error"] = safe_resolver_diagnostic(error) if collector in DNS_POSTURE_COLLECTORS else error
    if subject_scoped:
        row["subject_scoped"] = subject_scoped
    return row


def _call(
    *,
    collector: str,
    name: str,
    coverage: list[dict[str, Any]],
    log_event: AuditLogger | None,
    func: Callable[[], list[dict[str, Any]]],
    endpoint: str | None = None,
    bounded_sample: bool = False,
    subject_scoped: str | None = None,
) -> list[dict[str, Any]]:
    """Run one list read and record it on the coverage ledger.

    A list the client reports as cut short (``truncated``) is a coverage gap: its row is
    ``partial`` and carries the truncation reason, so the collector and the run are not ``ok``.
    ``bounded_sample`` marks a cut at a bound the collector chose, which is recorded but is not a gap.
    """
    start = time.perf_counter()
    truncated = False
    result_limit: int | None = None
    page_error: Exception | None = None
    try:
        rows = func()
        status = "ok"
        error_class = None
        error = None
        truncated = bool(getattr(rows, "truncated", False))
        result_limit = getattr(rows, "result_limit", None)
        page_error = getattr(rows, "page_error", None)
        if page_error is not None:
            # A later page failed: the rows read before it are kept, and the list is a partial read.
            status = "partial"
            error_class, error = classify_page_error(page_error)
    except Exception as exc:  # noqa: BLE001
        rows = []
        status = "failed"
        error_class, error = classify_google_error(exc)
    duration_ms = round((time.perf_counter() - start) * 1000, 2)
    row = _coverage(
        collector,
        name,
        status=status,
        item_count=len(rows),
        duration_ms=duration_ms,
        endpoint=endpoint,
        error_class=error_class,
        error=error,
        subject_scoped=subject_scoped,
    )
    if status != "failed":
        # The read completed on the collector's token: evidence of its scopes, independent of the row count.
        row["authenticated_read"] = True
    if result_limit:
        row["result_limit"] = result_limit
    if page_error is not None:
        record_truncation(row, list_name=name, rows=len(rows), limit=result_limit, reason=REASON_PAGINATION_FAILED)
    elif truncated and bounded_sample:
        row["bounded_sample"] = True
        row["collection_truncated"] = False
    elif truncated:
        reason = getattr(rows, "truncation_reason", None) or REASON_OPERATOR_LIMIT
        record_truncation(row, list_name=name, rows=len(rows), limit=result_limit, reason=reason)
    elif status == "ok":
        row["collection_truncated"] = False
    coverage.append(row)
    if log_event:
        log_event(
            "collector.endpoint.finished",
            "Google Workspace endpoint request completed",
            {
                "collector": collector,
                "endpoint_name": name,
                "status": row["status"],
                "item_count": len(rows),
                "duration_ms": duration_ms,
                "error_class": row.get("error_class"),
                "collection_truncated": bool(row.get("collection_truncated")),
            },
        )
    return rows


def _directory_list(
    collector: str,
    name: str,
    context: dict[str, Any],
    coverage: list[dict[str, Any]],
    read: Callable[[], list[dict[str, Any]]],
) -> list[dict[str, Any]]:
    """The Directory users or groups: the list that ``google_directory`` read in this run when the context holds it,
    with the cut or page error it came with, else a read of its own."""
    shared = context.get(name)
    reused = isinstance(shared, list)
    rows = _call(
        collector=collector,
        name=name,
        coverage=coverage,
        log_event=context.get("audit_logger"),
        endpoint=f"admin.directory.{name}.list",
        func=(lambda: shared) if reused else read,
    )
    if reused:
        # Not a request on this collector's token, so it proves none of its scopes.
        coverage[-1]["authenticated_read"] = False
        coverage[-1]["note"] = "The list that google_directory read in this run was used."
    return rows


def _list_users(client: Any, top: int | None) -> list[dict[str, Any]]:
    """The Directory users. A tenant always has an administrator's account, so an answer that names no user was not
    read: it is a failed ``malformed_response`` read, never an empty tenant."""
    users = client.list_directory("users", top=top)
    if not users and getattr(users, "page_error", None) is None:
        raise PolicyReadError("The Google Workspace users list is empty.", error_class=POLICY_MALFORMED_ERROR_CLASS)
    return users


class GoogleDirectoryCollector:
    name = "google_directory"
    description = "Google Workspace Directory users, groups, roles, domains, and OAuth grants."
    required_scopes = (
        "https://www.googleapis.com/auth/admin.directory.user.readonly",
        "https://www.googleapis.com/auth/admin.directory.group.readonly",
        "https://www.googleapis.com/auth/admin.directory.domain.readonly",
        "https://www.googleapis.com/auth/admin.directory.orgunit.readonly",
        "https://www.googleapis.com/auth/admin.directory.rolemanagement.readonly",
        "https://www.googleapis.com/auth/admin.directory.user.security",
    )

    def run(self, context: dict[str, Any]) -> CollectorResult:
        client = context.get("client")
        top = _context_limit(context)
        log_event: AuditLogger | None = context.get("audit_logger")
        coverage: list[dict[str, Any]] = []
        if client is None:
            row = _coverage(self.name, "client", status="failed", item_count=0, duration_ms=0, error_class="unauthenticated", error="google client unavailable")
            return CollectorResult(self.name, "partial", {}, 0, "Google client unavailable", coverage=[row])

        # Users and groups are listed for the whole customer (my_customer): the domain flag is a label,
        # so secondary and alias domains are never left out of the lists.
        users = _call(
            collector=self.name,
            name="users",
            coverage=coverage,
            log_event=log_event,
            endpoint="admin.directory.users.list",
            func=lambda: _list_users(client, top),
        )
        groups = _call(
            collector=self.name,
            name="groups",
            coverage=coverage,
            log_event=log_event,
            endpoint="admin.directory.groups.list",
            func=lambda: client.list_directory("groups", top=top),
        )
        domains = _call(
            collector=self.name,
            name="domains",
            coverage=coverage,
            log_event=log_event,
            endpoint="admin.directory.domains.list",
            func=lambda: client.list_directory("domains", top=top),
        )
        org_units = _call(
            collector=self.name,
            name="orgUnits",
            coverage=coverage,
            log_event=log_event,
            endpoint="admin.directory.orgunits.list",
            func=lambda: client.list_directory("orgUnits", top=top),
        )
        roles = _call(
            collector=self.name,
            name="roles",
            coverage=coverage,
            log_event=log_event,
            endpoint="admin.directory.roles.list",
            func=lambda: client.list_directory("roles", top=top),
        )
        role_assignments = _call(
            collector=self.name,
            name="roleAssignments",
            coverage=coverage,
            log_event=log_event,
            endpoint="admin.directory.roleAssignments.list",
            func=lambda: client.list_directory("roleAssignments", top=top),
        )

        group_members: list[dict[str, Any]] = []
        group_member_errors: list[dict[str, Any]] = []
        failures = _RepeatedFailure()
        for position, group in enumerate(groups[:top], start=1):
            group_email = str(group.get("email") or group.get("id") or "")
            if not group_email:
                continue
            members = _call(
                collector=self.name,
                name=f"groupMembers:{group_email}",
                coverage=coverage,
                log_event=log_event,
                endpoint="admin.directory.members.list",
                func=lambda group_email=group_email: client.list_group_members(group_email, top=top),
            )
            coverage_row = next((row for row in reversed(coverage) if row.get("name") == f"groupMembers:{group_email}"), None)
            if isinstance(coverage_row, dict) and coverage_row.get("status") != "ok":
                group_member_errors.append(
                    {
                        "groupEmail": group_email,
                        "error_class": coverage_row.get("error_class"),
                        "error": coverage_row.get("error"),
                    }
                )
            for member in members:
                group_members.append({"groupEmail": group_email, **member})
            if failures.stop(coverage_row):
                failures.record(coverage, self.name, "groupMembersFanout", total=len(groups[:top]), attempted=position,
                                scope="Group members, one read per group")
                break

        # Google returns each user's aliases with the user, in the users list. ``aliasesErrors`` stays for readers of the
        # section: no read of its own is left that could fail.
        aliases = [
            {"userKey": user.get("primaryEmail") or user.get("email") or user.get("id"), "id": user.get("id"),
             "primaryEmail": user.get("primaryEmail"), "alias": alias}
            for user in users
            for name in ("aliases", "nonEditableAliases")
            for alias in (user.get(name) if isinstance(user.get(name), list) else [])
            if isinstance(alias, str)
        ]
        oauth_grants: list[dict[str, Any]] = []
        oauth_grant_errors: list[dict[str, Any]] = []
        token_users = [user for user in users if user.get("primaryEmail") or user.get("email") or user.get("id")]
        token_total = len(token_users)
        token_limit = context.get("oauth_user_limit") or OAUTH_GRANT_USER_LIMIT
        if token_total > token_limit:
            # The accounts that matter most are read first: administrators, then active users.
            token_users = sorted(token_users, key=lambda user: (
                not (user.get("isAdmin") is True or user.get("isDelegatedAdmin") is True),
                bool(user.get("suspended") or user.get("archived")),
            ))[:token_limit]
            coverage.append(fanout_gap_row(
                self.name, "oauthGrantsFanout", total=token_total, expanded=token_limit, limit=token_limit,
                scope="OAuth grants, one read per user",
            ))
        failures = _RepeatedFailure()
        for position, user in enumerate(token_users, start=1):
            user_key = str(user.get("primaryEmail") or user.get("email") or user.get("id"))
            if hasattr(client, "list_user_tokens"):
                tokens = _call(
                    collector=self.name,
                    name=f"oauthGrants:{user_key}",
                    coverage=coverage,
                    log_event=log_event,
                    endpoint="admin.directory.tokens.list",
                    func=lambda user_key=user_key: client.list_user_tokens(user_key, top=top),
                )
                coverage_row = next((row for row in reversed(coverage) if row.get("name") == f"oauthGrants:{user_key}"), None)
                if isinstance(coverage_row, dict) and coverage_row.get("status") != "ok":
                    oauth_grant_errors.append(
                        {
                            "userKey": user_key,
                            "error_class": coverage_row.get("error_class"),
                            "error": coverage_row.get("error"),
                        }
                    )
                for token in tokens:
                    oauth_grants.append({"userKey": user_key, **token})
                if failures.stop(coverage_row):
                    failures.record(coverage, self.name, "oauthGrantsFanout", total=token_total, attempted=position,
                                    scope="OAuth grants, one read per user")
                    break

        payload = {
            "users": {"value": users},
            "aliases": {"value": aliases},
            "aliasesErrors": {"value": []},
            "groups": {"value": groups},
            "groupMembers": {"value": group_members},
            "groupMembersErrors": {"value": group_member_errors},
            "orgUnits": {"value": org_units},
            "domains": {"value": domains},
            "roles": {"value": roles},
            "roleAssignments": {"value": role_assignments},
            "oauthGrants": {"value": oauth_grants},
            "oauthGrantsErrors": {"value": oauth_grant_errors},
        }
        partial = any(row.get("status") != "ok" for row in coverage)
        return CollectorResult(
            self.name,
            "partial" if partial else "ok",
            payload,
            sum(int(row.get("item_count") or 0) for row in coverage),
            "Google Directory collector partially completed" if partial else "",
            coverage=coverage,
        )


def _report_event(application: str, event: Any) -> tuple[dict[str, Any] | None, bool]:
    """The part of one event that is kept, if any, and whether all of what a rule reads of it could be read."""
    name = event.get("name") if isinstance(event, dict) else None
    if not isinstance(name, str) or not name.strip():
        return None, False
    parameters = event.get("parameters", []) if application == "login" else []
    if not isinstance(parameters, list):
        return {"name": name}, False
    judged = [
        {field: item[field] for field in ("name", "value", "boolValue") if field in item}
        for item in parameters
        if isinstance(item, dict) and item.get("name") in ("login_challenge_status", "is_suspicious")
    ]
    return {"name": name, **({"parameters": judged} if judged else {})}, all(isinstance(item, dict) for item in parameters)


def report_activities(application: str, rows: list[Any]) -> tuple[list[dict[str, Any]], int]:
    """Report activities with only their id, time, actor address and event names, and the two parameters that the login
    rules read; and how many activities or events could not be read, or not in full."""
    kept: list[dict[str, Any]] = []
    unreadable = 0
    for row in rows:
        events = row.get("events", []) if isinstance(row, dict) else None
        if not isinstance(events, list):
            unreadable += 1
            continue
        read = [_report_event(application, event) for event in events]
        unreadable += sum(not whole for _, whole in read)
        activity: dict[str, Any] = {}
        if "id" in row:
            identity = row["id"]
            # An id of another shape is left for the customer id check, which withholds it.
            activity["id"] = {
                field: identity[field] for field in ("time", "uniqueQualifier") if field in identity
            } if valid_activity_id(identity) else identity
        actor = row.get("actor")
        if isinstance(actor, dict) and isinstance(actor.get("email"), str):
            activity["actor"] = {"email": actor["email"]}
        kept.append({**activity, "events": [event for event, _ in read if event is not None]})
    return kept, unreadable


def _read_report_activities(client: Any, application: str, **bounds: Any) -> CollectedRows:
    rows = client.list_report_activities(application, **bounds)
    kept, unreadable = report_activities(application, rows)
    result = CollectedRows(
        kept,
        truncated=bool(getattr(rows, "truncated", False)),
        result_limit=getattr(rows, "result_limit", None),
        page_error=getattr(rows, "page_error", None),
    )
    if unreadable and result.page_error is None:
        result.page_error = unreadable_rows_error()
    return result


def replay_report_payload(collector: str, payload: Any) -> Any:
    """A sample's report logs as the live collector keeps them. A log with an activity or event that cannot be read is
    marked as the incomplete read it is."""
    if collector != "google_reports" or not isinstance(payload, dict):
        return payload
    replayed = dict(payload)
    for name, section in payload.items():
        if not isinstance(section, dict) or "value" not in section:
            continue
        rows = section["value"]
        kept, unreadable = report_activities(name.removesuffix("Activities"), rows) if isinstance(rows, list) else ([], 1)
        replayed[name] = {**section, "value": kept}
        if unreadable and not (section.get("error") or section.get("error_class")):
            replayed[name].update(
                status="partial",
                error_class=POLICY_MALFORMED_ERROR_CLASS,
                error=f"{name}: {unreadable} activities or events cannot be read in full.",
            )
    return replayed


def drop_descriptions(collector: str, payload: Any) -> Any:
    """A sample's groups, calendars and calendar resources without the free text that a live read never asks for."""
    dropped = {
        "google_directory": {"groups": ("description",)},
        "google_calendar_posture": {
            "calendars": ("description", "location"),
            "calendarResources": ("resourceDescription", "userVisibleDescription"),
        },
    }.get(collector)
    if dropped is None or not isinstance(payload, dict):
        return payload
    kept = dict(payload)
    for name, fields in dropped.items():
        section = payload.get(name)
        if isinstance(section, dict) and isinstance(section.get("value"), list):
            kept[name] = {**section, "value": [
                {key: value for key, value in row.items() if key not in fields} if isinstance(row, dict) else row
                for row in section["value"]
            ]}
    return kept


class GoogleReportsCollector:
    name = "google_reports"
    description = "Google Workspace Reports audit events."
    required_scopes = ("https://www.googleapis.com/auth/admin.reports.audit.readonly",)
    # The rules judge the login and admin logs. The other five are kept, without parameters, as a record of who did
    # what and when for whoever investigates a finding.
    applications = ("admin", "login", "token", "drive", "mobile", "groups", "chrome")

    def run(self, context: dict[str, Any]) -> CollectorResult:
        client = context.get("client")
        top = _context_limit(context)
        since = context.get("since")
        until = context.get("until")
        log_event: AuditLogger | None = context.get("audit_logger")
        coverage: list[dict[str, Any]] = []
        payload: dict[str, Any] = {}
        if client is None:
            row = _coverage(self.name, "client", status="failed", item_count=0, duration_ms=0, error_class="unauthenticated", error="google client unavailable")
            return CollectorResult(self.name, "partial", {}, 0, "Google client unavailable", coverage=[row])
        log_limit, sampled = _stream_limit(top)
        for application in self.applications:
            key = f"{application}Activities"
            rows = _call(
                collector=self.name,
                name=key,
                coverage=coverage,
                log_event=log_event,
                endpoint=f"admin.reports.activities.{application}",
                func=lambda application=application: _read_report_activities(
                    client, application, top=log_limit, start_time=since, end_time=until),
                bounded_sample=sampled,
            )
            payload[key] = {"value": rows}
            if since or until:
                # Events outside the window were not read, so a rule that finds nothing in the log has not passed.
                payload[key][TIME_WINDOW_KEY] = {"since": since or None, "until": until or None}
        partial = any(row.get("status") != "ok" for row in coverage)
        return CollectorResult(self.name, "partial" if partial else "ok", payload, sum(len(v["value"]) for v in payload.values()), coverage=coverage)


class GoogleAlertCenterCollector:
    name = "google_alert_center"
    description = "Google Workspace Alert Center active alerts."
    required_scopes = ("https://www.googleapis.com/auth/apps.alerts",)

    def run(self, context: dict[str, Any]) -> CollectorResult:
        client = context.get("client")
        top = _context_limit(context)
        coverage: list[dict[str, Any]] = []
        log_event: AuditLogger | None = context.get("audit_logger")
        if client is None:
            row = _coverage(self.name, "client", status="failed", item_count=0, duration_ms=0, error_class="unauthenticated", error="google client unavailable")
            return CollectorResult(self.name, "partial", {}, 0, "Google client unavailable", coverage=[row])
        alerts = _call(
            collector=self.name,
            name="alerts",
            coverage=coverage,
            log_event=log_event,
            endpoint="alertcenter.alerts.list",
            func=lambda: client.list_alerts(top=top),
        )
        partial = any(row.get("status") != "ok" for row in coverage)
        return CollectorResult(self.name, "partial" if partial else "ok", {"alerts": {"value": alerts}}, len(alerts), coverage=coverage)


class GoogleGmailSettingsCollector:
    name = "google_gmail_settings"
    description = (
        "Gmail forwarding, filters, aliases, send-as, and delegates, read per mailbox "
        "(as each user under domain-wide delegation; the signed-in mailbox only otherwise)."
    )
    required_scopes = (
        "https://www.googleapis.com/auth/gmail.settings.basic",
        "https://www.googleapis.com/auth/admin.directory.user.readonly",
    )

    def run(self, context: dict[str, Any]) -> CollectorResult:
        client = context.get("client")
        top = _context_limit(context)
        coverage: list[dict[str, Any]] = []
        if client is None:
            row = _coverage(self.name, "client", status="failed", item_count=0, duration_ms=0, error_class="unauthenticated", error="google client unavailable")
            return CollectorResult(self.name, "partial", {}, 0, "Google client unavailable", coverage=[row])
        users = _directory_list(self.name, "users", context, coverage, lambda: _list_users(client, top))
        # A client that cannot act as other users (OAuth) reads only the signed-in mailbox; a fake or a
        # delegated client reads every user's own settings.
        per_user = bool(getattr(client, "per_user_delegation", True))
        subject_scope = SUBJECT_SCOPE_USER if per_user else SUBJECT_SCOPE_ADMIN

        emails: list[str] = []
        unreadable_users = 0
        skipped_inactive = 0
        for user in users:
            user_email = str(user.get("primaryEmail") or user.get("email") or "")
            if user.get("suspended") or user.get("archived"):
                skipped_inactive += 1
                continue
            if not gmail_mailbox_identifier(user_email):
                # A Directory address that names no single mailbox, or none at all, is never used as a delegated subject, a
                # coverage name or a bundle value: it is one unreadable mailbox.
                unreadable_users += 1
                continue
            emails.append(user_email)

        if per_user:
            limit = top or MAILBOX_FANOUT_LIMIT
            targets = emails[:limit]
            if len(emails) > len(targets):
                coverage.append(
                    fanout_gap_row(
                        self.name,
                        "mailboxSettingsFanout",
                        total=len(emails),
                        expanded=len(targets),
                        limit=limit,
                        scope="Gmail settings, one delegated read per user",
                    )
                )
        else:
            targets = ["me"]
            unread = len(emails) + unreadable_users
            if unread:
                coverage.append(
                    _coverage(
                        self.name,
                        "mailboxSettingsScope",
                        status="partial",
                        item_count=0,
                        duration_ms=0,
                        endpoint="gmail.users.settings",
                        error_class="subject_scope",
                        error=(
                            f"Gmail settings were read for the signed-in mailbox only; the other {unread} users were "
                            "not read because these credentials cannot act as another user, and mailbox delegates "
                            "can be listed only under domain-wide delegation. Use domain-wide delegation for per-user "
                            "evidence."
                        ),
                        subject_scoped=SUBJECT_SCOPE_ADMIN,
                    )
                )
        if skipped_inactive:
            skipped_row = _coverage(
                self.name,
                "mailboxSettingsSkipped",
                status="ok",
                item_count=0,
                duration_ms=0,
                endpoint="gmail.users.settings",
                subject_scoped=subject_scope,
            )
            skipped_row["skipped_suspended"] = skipped_inactive
            skipped_row["note"] = (
                f"{skipped_inactive} suspended or archived mailboxes were not read: delegation does not act as an inactive account."
            )
            coverage.append(skipped_row)

        rows: list[dict[str, Any]] = []
        for _ in range(unreadable_users if per_user else 0):
            rows.append({"userEmail": UNREADABLE_MAILBOX})
            coverage.append(
                _coverage(
                    self.name,
                    "mailboxSettings:unknown",
                    status="failed",
                    item_count=0,
                    duration_ms=0,
                    endpoint="gmail.users.settings",
                    error_class="malformed_response",
                    error="The Directory user record names no readable mailbox.",
                    subject_scoped=subject_scope,
                )
            )
        failures = _RepeatedFailure()
        for position, user_email in enumerate(targets, start=1):
            start = time.perf_counter()
            try:
                settings = minimise_gmail_settings(client.get_gmail_settings_for_user(user_email))
                rows.append(settings)
                # The client keeps each failed settings read as ``<name>_error``: all failing fails the mailbox.
                status, error_class, error = gmail_settings_status(settings)
                not_applicable = gmail_mail_service_not_enabled(settings)
            except Exception as exc:  # noqa: BLE001
                status, not_applicable = "failed", False
                error_class, error = classify_google_error(exc)
            duration_ms = round((time.perf_counter() - start) * 1000, 2)
            row = _coverage(
                self.name,
                f"mailboxSettings:{user_email}",
                status=status,
                item_count=0 if status == "failed" or not_applicable else 1,
                duration_ms=duration_ms,
                endpoint="gmail.users.settings",
                error_class=error_class,
                error=error,
                subject_scoped=subject_scope,
            )
            if not_applicable:
                # The user has no Gmail service: no mailbox to read, which is not a failed read.
                row["not_applicable"] = GMAIL_NOT_APPLICABLE_REASON
            coverage.append(row)
            if per_user and failures.stop(row):
                failures.record(coverage, self.name, "mailboxSettingsFanout", total=len(emails), attempted=position,
                                scope="Gmail settings, one delegated read per user")
                break
        partial = any(row.get("status") != "ok" for row in coverage)
        return CollectorResult(self.name, "partial" if partial else "ok", {"mailboxSettings": {"value": rows}}, len(rows), coverage=coverage)


class GoogleDevicesCollector:
    name = "google_devices"
    description = "Google Workspace mobile and ChromeOS inventory."
    required_scopes = (
        "https://www.googleapis.com/auth/admin.directory.device.mobile.readonly",
        "https://www.googleapis.com/auth/admin.directory.device.chromeos.readonly",
    )

    def run(self, context: dict[str, Any]) -> CollectorResult:
        client = context.get("client")
        top = _context_limit(context)
        coverage: list[dict[str, Any]] = []
        log_event: AuditLogger | None = context.get("audit_logger")
        if client is None:
            row = _coverage(self.name, "client", status="failed", item_count=0, duration_ms=0, error_class="unauthenticated", error="google client unavailable")
            return CollectorResult(self.name, "partial", {}, 0, "Google client unavailable", coverage=[row])
        mobile = _call(
            collector=self.name,
            name="mobileDevices",
            coverage=coverage,
            log_event=log_event,
            endpoint="admin.directory.mobiledevices.list",
            func=lambda: client.list_devices("mobile", top=top),
        )
        chromeos = _call(
            collector=self.name,
            name="chromeosDevices",
            coverage=coverage,
            log_event=log_event,
            endpoint="admin.directory.chromeosdevices.list",
            func=lambda: client.list_devices("chromeos", top=top),
        )
        partial = any(row.get("status") != "ok" for row in coverage)
        return CollectorResult(
            self.name,
            "partial" if partial else "ok",
            {"mobileDevices": {"value": mobile}, "chromeosDevices": {"value": chromeos}},
            len(mobile) + len(chromeos),
            coverage=coverage,
        )


# The two payloads of the one Policy API read, in the order they are written.
POLICY_SECTIONS = ("twoStepVerificationPolicies", "policySettings")

# ---- Policy API row validation -------------------------------------------------------------------------------
#
# Every field the collector and the normaliser read from a Policy API policy, and what makes it unreadable. A row
# with any problem is never complete or unconditional evidence: the collector and a replay mark the read partial,
# the normaliser leaves the affected setting out (``unusable_scopes`` or ``unusable_sections``) and the read
# incomplete, and an affected 2-step verification status becomes unknown. ``""`` is proto3 JSON's unset string, so an empty
# ``orgUnit``, ``group`` or ``query`` is the field left out; a key that is present and holds null is not left out, it
# is the wrong type. A minimised policy carries ``query_scope`` (see ``policy_query_scope``) in place of ``query``.
#
# | field                       | absent              | null / wrong type | blank, malformed or out of range           |
# |-----------------------------|---------------------|-------------------|--------------------------------------------|
# | policy                      | -                   | policy_invalid    | -                                          |
# | name, customer (dropped)    | fine                | name_invalid      | -                                          |
# | type                        | fine (unspecified)  | policy_type_invalid | not a PolicyType enum member                      |
# | setting                     | setting_invalid     | setting_invalid   | -                                          |
# | setting.type                | setting_type_invalid| same              | not ``settings/<a>.<b>``; outside the filter: setting_type_not_requested |
# | setting.value               | value_missing       | value_invalid     | unreadable schema field or address list: value_unreadable |
# | policyQuery                 | query_object_invalid| same              | -                                          |
# | policyQuery.orgUnit, group  | fine (one required: target_missing) | org_unit_invalid / group_invalid | not ``orgUnits/<id>`` / ``groups/<id>`` or a system group id |
# | policyQuery.sortOrder       | fine (proto3 0)     | sort_order_invalid| NaN, infinite or outside the double range  |
# | policyQuery.query           | fine                | fine              | never decides a setting: ranked by target and sortOrder alone, as ScubaGoggles v1.1.0 (DEC-193) |
# | policyQuery.query_scope     | fine                | fine              | descriptive only; an unknown word replays as ``unreadable`` |
# | 2SV enforcedFrom            | fine (not enforced) | two_step_value_invalid | blank or not an RFC 3339 timestamp    |
# | 2SV allowEnrollment         | fine                | two_step_value_invalid | not a Boolean                         |
# | 2SV allowedSignInFactorSet  | fine                | two_step_value_invalid | not a documented member: kept as ``unrecognised`` |
# | 2SV enrollmentGracePeriod   | fine                | two_step_value_invalid | not a ``<seconds>s`` duration         |
# | 2SV camelCase vs snake_case | -                   | -                 | both present and different: two_step_value_conflict |

def policy_query_target(query: dict[str, Any], key: str) -> str | None | Literal[False]:
    """``policy_target`` of ``policyQuery[key]``: ``None`` when the key is left out, ``False`` when it holds null."""
    if key not in query:
        return None
    return policy_target(query[key], "orgUnits/" if key == "orgUnit" else "groups/")


def policy_value_unreadable(value: Any) -> bool:
    """A null in the typed projection records a field whose value could not be read."""
    if isinstance(value, dict):
        return any(policy_value_unreadable(item) for item in value.values())
    if isinstance(value, list):
        return any(policy_value_unreadable(item) for item in value)
    return value is None


def _two_step_value_problems(value: dict[str, Any]) -> list[str]:
    problems: list[str] = []
    for camel, snake in TWO_STEP_VALUE_FIELDS.items():
        present = [value[name] for name in (camel, snake) if name in value]
        if any(item is None for item in present):
            problems.append("two_step_value_invalid")
        elif len(present) == 2 and present[0] != present[1]:
            problems.append("two_step_value_conflict")
    return problems


def policy_problems(policy: Any) -> tuple[str, ...]:
    """The fixed problem codes of one Policy API policy (raw or minimised); ``()`` when every read field is sound.

    A well-formed CEL expression may be unplaceable. Its setting and target still identify the affected scope.
    """
    if not isinstance(policy, dict):
        return ("policy_invalid",)
    if policy_is_unrecognised(policy):
        return ()
    problems: list[str] = []
    if any(key in policy and not isinstance(policy[key], str) for key in ("name", "customer")):
        problems.append("name_invalid")
    if "type" in policy and policy["type"] not in POLICY_TYPES:
        problems.append("policy_type_invalid")
    setting = policy.get("setting")
    if not isinstance(setting, dict):
        problems.append("setting_invalid")
    else:
        setting_type = setting.get("type")
        if not isinstance(setting_type, str) or not POLICY_SETTING_TYPE.fullmatch(setting_type):
            problems.append("setting_type_invalid")
        elif not POLICY_TYPE_ALLOWED.fullmatch(setting_type):
            problems.append("setting_type_not_requested")
        elif policy_value_schema(setting_type) is None:
            problems.append("setting_type_unknown")
        if "value" not in setting:
            problems.append("value_missing")
        elif not isinstance(setting["value"], dict):
            problems.append("value_invalid")
        elif policy_value_schema(setting_type) is not None:
            projected = minimise_policy_value(setting_type, setting["value"])
            if setting_type.startswith(TWO_STEP_SETTING_PREFIX):
                problems.extend(_two_step_value_problems(projected))
            if policy_value_unreadable(projected) and "two_step_value_invalid" not in problems:
                problems.append("value_unreadable")
    query = policy.get("policyQuery")
    if not isinstance(query, dict):
        problems.append("query_object_invalid")
    else:
        org_unit = policy_query_target(query, "orgUnit")
        group = policy_query_target(query, "group")
        if org_unit is False:
            problems.append("org_unit_invalid")
        if group is False:
            problems.append("group_invalid")
        if org_unit is None and group is None:
            problems.append("target_missing")
        if "sortOrder" in query and not finite_policy_number(query["sortOrder"]):
            problems.append("sort_order_invalid")
    return tuple(sorted(set(problems)))


# Problems that leave a policy's setting section unknown, and ones that leave its targets unknown.
POLICY_SECTION_PROBLEMS = frozenset({"policy_invalid", "setting_invalid", "setting_type_invalid", "setting_type_not_requested", "setting_type_unknown"})
POLICY_TARGET_PROBLEMS = frozenset({"query_object_invalid", "org_unit_invalid", "group_invalid", "target_missing"})


def policy_row_readable(policy: Any) -> bool:
    """Whether one Policy API policy has every field its readers rely on (see :func:`policy_problems`)."""
    return not policy_problems(policy)


def _is_two_step_policy(policy: Any) -> bool:
    setting = policy.get("setting") if isinstance(policy, dict) else None
    return isinstance(setting, dict) and isinstance(setting.get("type"), str) and setting["type"].startswith(TWO_STEP_SETTING_PREFIX)


def _requested(policy: Any) -> Any:
    """A policy whose setting type the filter did not ask for keeps only a sound type, never its value."""
    setting = policy.get("setting") if isinstance(policy, dict) else None
    if not isinstance(setting, dict):
        return policy
    setting_type = setting.get("type")
    if (isinstance(setting_type, str) and POLICY_TYPE_ALLOWED.fullmatch(setting_type)) or policy_is_unrecognised(policy):
        return policy
    kept = {"type": setting_type} if isinstance(setting_type, str) and POLICY_SETTING_TYPE.fullmatch(setting_type) else {}
    return {**policy, "setting": kept}


def _malformed_policy_error(bad: int, total: int) -> str:
    return f"{bad} of {total} policies returned by the read cannot be read; the settings they hold are unknown."


def replay_policy_payload(collector: str, payload: Any) -> Any:
    """A replayed ``google_policies`` payload with only fixed vocabulary in its markers and no unrequested content.

    Only the two policy sections are kept. A section that is not an object becomes ``null`` (a failed read, see
    :func:`policy_replay_rows`). A section's error text, class and cut markers are reduced to fixed values (see
    :func:`minimise_policy_section`), so a sample cannot carry a customer id or a path into the bundle through them.
    Any other collector's payload is returned as it is.
    """
    if collector != "google_policies" or not isinstance(payload, dict):
        return payload
    result: dict[str, Any] = {}
    for name in POLICY_SECTIONS:
        if name not in payload:
            continue
        section = payload[name]
        if not isinstance(section, dict):
            result[name] = None
            continue
        section = minimise_policy_section(name, section)
        if isinstance(section.get("value"), list):
            section["value"] = [_requested(policy) for policy in section["value"]]
        result[name] = section
    return result


def two_step_subset_differs(payload: dict[str, Any]) -> bool:
    """Whether a payload holding both sections has a 2-step verification list that is not the widened read's subset."""
    two_step, settings = payload.get("twoStepVerificationPolicies"), payload.get("policySettings")
    if not isinstance(two_step, dict) or not isinstance(settings, dict):
        return False
    listed, read = two_step.get("value"), settings.get("value")
    if not isinstance(listed, list) or not isinstance(read, list):
        return False

    def canonical(rows: list[Any]) -> list[str]:
        return sorted(json.dumps(row, sort_keys=True) for row in minimise_policy_settings(rows))

    return canonical(listed) != canonical([row for row in read if _is_two_step_policy(row)])


def _two_step_carried(payload: dict[str, Any]) -> bool:
    """Whether the replayed ``policySettings`` list holds the 2-step verification list (its widened read)."""
    settings = payload.get("policySettings")
    return (isinstance(settings, dict) and isinstance(settings.get("value"), list) and bool(settings["value"])
            and not (settings.get("error") or settings.get("error_class") or section_was_cut(settings))
            and not two_step_subset_differs(payload))


def policy_replay_rows(collector: str, payload: Any) -> list[dict[str, Any]]:
    """Coverage rows for a replayed ``google_policies`` payload whose sections cannot be read.

    A section present under its name but not an object with a ``value`` list (``null``, a list, a string) is a failed
    read, and so is a ``policySettings`` list with no policies (every read of the allow-listed types returns some). A
    section with policies that cannot be read (:func:`policy_problems`), or a 2-step verification list that is not the
    subset of the widened read, is a partial read; a 2-step verification list that is that subset gets no row for its
    unreadable policies, since the ``policySettings`` row counts them and attributes each to its scope, as live. A section the sample leaves out is the older shape and gets no row
    here, and a section that carries an error or a cut marker is already replayed from that marker.
    """
    if collector != "google_policies" or not isinstance(payload, dict):
        return []
    rows: list[dict[str, Any]] = []
    for name in POLICY_SECTIONS:
        if name not in payload:
            continue
        section = payload[name]
        if isinstance(section, dict) and (section.get("error") or section.get("error_class") or section_was_cut(section)):
            continue
        values = section.get("value") if isinstance(section, dict) else None
        if not isinstance(values, list) or (not values and (name == "policySettings" or "policySettings" not in payload)):
            status, item_count, error = "failed", 0, f"google_policies.{name}: the offline sample holds no readable policies in this section."
        else:
            bad = sum(1 for policy in values if not policy_row_readable(policy))
            if bad and name == "twoStepVerificationPolicies" and _two_step_carried(payload):
                # The live collector writes one row, for policySettings, whose row validation already counts these
                # rows and attributes each to its own setting and scope. A second partial row here would make the
                # whole policy read incomplete on replay where the live run is complete but for those scopes.
                continue
            if bad:
                status, item_count, error = "partial", len(values), _malformed_policy_error(bad, len(values))
            elif name == "twoStepVerificationPolicies" and two_step_subset_differs(payload):
                status, item_count = "partial", len(values)
                error = "google_policies.twoStepVerificationPolicies: the list is not the 2-step verification part of policySettings."
            else:
                continue
        rows.append(
            {
                "collector": collector,
                "type": OFFLINE_ROW_TYPE,
                "name": name,
                "status": status,
                "item_count": item_count,
                "error_class": POLICY_MALFORMED_ERROR_CLASS,
                "error": error,
                "policy_row_validation": status == "partial",
                "message": "Replayed from an offline sample whose policies section cannot be read.",
            }
        )
    return rows


def _policy_sections(policies: list[Any], markers: dict[str, Any]) -> dict[str, Any]:
    """The two payloads of one read, each carrying the read's outcome so a replay of the raw evidence keeps it.

    Both drop ``customer`` and ``name`` (a customer id and a raw policy id); the SCuBA payload also reduces Gmail
    address lists to counts. A policy of a type the filter did not ask for keeps no value. The 2-step verification
    subset keeps its shape otherwise.
    """
    policies = [_requested(policy) for policy in policies]
    two_step = minimise_policy_settings([policy for policy in policies if _is_two_step_policy(policy)])
    settings = minimise_policy_settings(list(policies))
    sections: dict[str, Any] = {}
    for name, values in (("twoStepVerificationPolicies", two_step), ("policySettings", settings)):
        section: dict[str, Any] = {"value": values}
        for key, item in markers.items():
            section[key] = len(values) if key == "item_count" else item
        sections[name] = section
    return sections


class GooglePoliciesCollector:
    name = "google_policies"
    description = (
        "Google Workspace Cloud Identity policies: the setting types the SCuBA baselines read, "
        "including the organisation's 2-step verification enforcement."
    )
    required_scopes = (POLICIES_SCOPE,)

    def run(self, context: dict[str, Any]) -> CollectorResult:
        client = context.get("client")
        log_event: AuditLogger | None = context.get("audit_logger")
        coverage: list[dict[str, Any]] = []
        if client is None:
            row = _coverage(self.name, "client", status="failed", item_count=0, duration_ms=0, error_class="unauthenticated", error="google client unavailable")
            return CollectorResult(self.name, "partial", {}, 0, "Google client unavailable", coverage=[row])
        # One read of every allow-listed setting type, never bounded by the operator's ``--top`` (the client's own
        # bounds stop a runaway read). Its coverage row (``policySettings``) is the completeness signal for both
        # payloads: a failed or unreadable first page or no policies (failed), a cut at a bound or a later page error
        # or unreadable page (partial, cut), or policies that cannot be read (partial) make it not ok, and the
        # failure or cut is written on both raw sections so a replay cannot read the evidence as complete.
        policies = _call(
            collector=self.name,
            name="policySettings",
            coverage=coverage,
            log_event=log_event,
            endpoint="cloudidentity.policies.list",
            func=lambda: client.list_policies(),
        )
        row = coverage[-1]
        if row.get("status") == "ok" and not policies:
            # The client raises on an empty read; any other source of an empty list has read nothing either.
            row.update(status="failed", error_class=POLICY_MALFORMED_ERROR_CLASS, error=str(policy_malformed_error(later_page=False)))
            row.pop("collection_truncated", None)
        markers: dict[str, Any] = {}
        if row.get("status") == "failed":
            markers = {"error_class": row.get("error_class"), "error": row.get("error")}
        elif row.get("collection_truncated") is True:
            markers = {"collection_truncated": True, "truncation_reason": row.get("truncation_reason"), "item_count": None}
            if row.get("result_limit"):
                markers["result_limit"] = row["result_limit"]
        bad = sum(1 for policy in policies if not policy_row_readable(policy))
        if bad and row.get("status") == "ok":
            row.update(status="partial", error_class=POLICY_MALFORMED_ERROR_CLASS, error=_malformed_policy_error(bad, len(policies)), policy_row_validation=True)
        partial = any(item.get("status") != "ok" for item in coverage)
        return CollectorResult(
            self.name,
            "partial" if partial else "ok",
            _policy_sections(list(policies), markers),
            len(policies),
            coverage=coverage,
        )


_SCUBA_EVENT_PARAMETERS = frozenset({"SETTING_NAME", "NEW_VALUE", "ORG_UNIT_NAME", "GROUP_EMAIL", "APPLICATION_NAME"})
_GROUP_EMAIL = re.compile(r"[A-Za-z0-9.!#$%&'*+_=~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
_TARGET_PATH_OR_URI = re.compile(
    r"(?:^[a-z][a-z0-9+.-]*:/|://|(?:^|\s)/(?:users|volumes|home|tmp|var|private)(?:/|$))",
    re.IGNORECASE,
)
SCUBA_READ_SECTIONS = {
    "google_setting_events": "settingEvents",
    "google_sso_assignments": "inboundSsoAssignments",
    "google_breach_events": "breachEvents",
    "google_token_authorize_events": "tokenAuthorizeEvents",
}
# Streams read by a pinned Reports event collector (the breach sweep shares the setting-events read and window logic).
EVENT_STREAM_COLLECTORS = frozenset({"google_setting_events", "google_breach_events", "google_token_authorize_events"})


# Parameters kept per breach event (Reports API admin event reference). Everything else is dropped on read.
_BREACH_EVENT_PARAMETERS = {
    "AUTHORIZE_API_CLIENT_ACCESS": frozenset({"API_CLIENT_NAME", "API_SCOPES"}),
    "REMOVE_API_CLIENT_ACCESS": frozenset({"API_CLIENT_NAME"}),
    "GRANT_ADMIN_PRIVILEGE": frozenset({"USER_EMAIL"}),
    "ASSIGN_ROLE": frozenset({"ROLE_NAME", "USER_EMAIL"}),
}
# Parameters a breach event must carry to be evidence at all (Reports API admin event reference): a grant with no
# client name, or an authorisation with no scope list, cannot be judged, so the stream reads incomplete.
_BREACH_REQUIRED_PARAMETERS = {
    "AUTHORIZE_API_CLIENT_ACCESS": frozenset({"API_CLIENT_NAME", "API_SCOPES"}),
    "REMOVE_API_CLIENT_ACCESS": frozenset({"API_CLIENT_NAME"}),
    "GRANT_ADMIN_PRIVILEGE": frozenset({"USER_EMAIL"}),
    "ASSIGN_ROLE": frozenset({"ROLE_NAME", "USER_EMAIL"}),
}
_BREACH_MULTI_VALUE_PARAMETERS = frozenset({"API_SCOPES"})
# The breach read asks Reports for this many days, the same explicit bounds on all four streams. Admin events are
# kept about six months, so 180 days never claims more than the API holds.
BREACH_READ_DAYS = 180
BREACH_COVERAGE_TOLERANCE = timedelta(hours=1)
_BREACH_STREAM_STATUSES = frozenset({"ok", "partial", "failed"})


_BREACH_STREAM_KEYS = frozenset({"event", "status", "collection_truncated", "window_start", "window_end"})


def breach_streams(value: Any) -> list[dict[str, Any]] | None:
    """The saved per-stream outcomes of a breach read, exactly as the collector writes them; None when they are not.

    The collector writes one object per pinned event, each with exactly ``event``, ``status`` (``ok``, ``partial`` or
    ``failed``), ``collection_truncated`` (a real boolean) and the ``window_start`` and ``window_end`` strings. A
    missing or extra stream, a duplicate event, an unknown or non-string status, a truncation flag that is not a
    boolean, or any other key reads as malformed (None), so a replay never reads a stream complete on a value this
    code did not write and never lets a later entry overwrite an earlier one.
    """
    if not isinstance(value, list) or len(value) != len(BREACH_ADMIN_EVENTS):
        return None
    out: list[dict[str, Any]] = []
    for item in value:
        if not isinstance(item, dict) or set(item) != _BREACH_STREAM_KEYS:
            return None
        event, status, cut = item["event"], item["status"], item["collection_truncated"]
        if not isinstance(event, str) or event not in BREACH_ADMIN_EVENTS or any(row["event"] == event for row in out):
            return None
        if not isinstance(status, str) or status not in _BREACH_STREAM_STATUSES or type(cut) is not bool:
            return None
        if not all(isinstance(item[key], str) and 0 < len(item[key]) <= 64 for key in ("window_start", "window_end")):
            return None
        out.append({key: item[key] for key in ("event", "status", "collection_truncated", "window_start", "window_end")})
    return out


_BREACH_VALUE_LIMIT = 2048
_BREACH_MULTI_VALUE_LIMIT = 200


def _scuba_application_allowed(value: str | None) -> bool:
    return value in {
        "Assured Controls", "Chat", "Context-Aware Access", "Data regions", "Drive and Docs", "Gemini app",
        "Gemini in Workspace", "Gemini in Workspace apps", "Gmail", "Google Chat", "Google Meet", "Google Meet GenAI",
        "Security", "SSO",
    }


@lru_cache(maxsize=1)
def _event_value_fields() -> dict[str, tuple[frozenset[str], bool]]:
    fields: dict[str, tuple[frozenset[str], bool]] = {}
    for row in catalogue()["policies"].values():
        if row["kind"] == "setting_event":
            for slot in row["params"]["setting_slots"]:
                categories = "required_values" in slot
                values = slot["required_values"] if categories else [*slot["good_values"], *slot["bad_values"]]
                for name in slot.get("setting_names", slot.get("event_names", [])):
                    fields[name] = frozenset(values), categories
    return fields


def _event_parameters(event: dict[str, Any]) -> dict[str, str | None] | None:
    parameters = event.get("event_parameters", event.get("parameters", []))
    if not isinstance(parameters, list):
        return None
    values: dict[str, str | None] = {}
    for parameter in parameters:
        if not isinstance(parameter, dict) or not isinstance(name := parameter.get("name"), str):
            return None
        if name not in _SCUBA_EVENT_PARAMETERS:
            continue
        value = parameter.get("value")
        # An OU name or path is an opaque identity key (``_scuba_org_unit``): edge whitespace such as a trailing line
        # separator is part of the unit's name, so it is matched exactly, never dropped or trimmed.
        edged = isinstance(value, str) and name != "ORG_UNIT_NAME" and value != value.strip()
        if (name in values or set(parameter) != {"name", "value"} or not isinstance(value, str)
                or not value or len(value) > 2048 or edged):
            values[name] = None
        else:
            values[name] = value
    return values


def _scuba_group_email(value: str) -> bool:
    return len(value) <= 254 and bool(_GROUP_EMAIL.fullmatch(value))


def _scuba_org_unit(value: str) -> bool:
    """A Reports OU name or path: an identity key (``identity.identity_key``; it is joined to a Directory id, never
    kept) that carries no path, URI, customer id or backslash and no ``.`` or ``..`` segment."""
    return (
        identity_key(value) and len(value) <= 512 and not any(part in ("..", ".") for part in value.split("/"))
        and not _TARGET_PATH_OR_URI.search(value) and WITHHELD not in value and "\\" not in value
    )


def _setting_event(event: dict[str, Any]) -> dict[str, Any] | None:
    values = _event_parameters(event)
    if values is None:
        return None
    name = event["name"]
    setting = values.get("SETTING_NAME")
    if setting is None and ("SETTING_NAME" in values or name.endswith("_APPLICATION_SETTING")):
        return None
    if setting is not None and not setting.isprintable():
        return None
    fields = _event_value_fields()
    allowed = fields.get(name) or fields.get(setting or "")
    if allowed is None:
        # Its name or readable setting proves this activity is outside the audited controls.
        # Its value and target can be free text and cannot weaken unrelated SCuBA evidence.
        parameters = [{"name": "SETTING_NAME", "value": "unrecognised"}] if setting is not None else []
        return {"name": name, "event_parameters": parameters}
    org_unit, group = values.get("ORG_UNIT_NAME"), values.get("GROUP_EMAIL")
    application = values.get("APPLICATION_NAME")
    application_unusable = "APPLICATION_NAME" in values and (application is None or not application.isprintable())
    deletion = name == "DELETE_APPLICATION_SETTING"
    target_unusable = (
        ("ORG_UNIT_NAME" in values and (org_unit is None or not _scuba_org_unit(org_unit)))
        or ("GROUP_EMAIL" in values and (group is None or not _scuba_group_email(group)))
        or (name != "TOGGLE_CAA_ENABLEMENT" and org_unit is None and group is None)
        or (deletion and ("NEW_VALUE" in values or application_unusable))
    )
    if target_unusable:
        # A guarded group must not turn into an OU-level change, even if the payload named an OU.
        values.pop("ORG_UNIT_NAME", None)
        values.pop("GROUP_EMAIL", None)
    value = values.pop("NEW_VALUE", None)
    if not deletion:
        known, categories = allowed
        value_usable = value is not None and (_categories(value, known) is not None if categories else value in known)
        values["NEW_VALUE"] = value if value_usable and not (target_unusable or application_unusable) else "unrecognised"
    if setting is not None and setting not in fields:
        values["SETTING_NAME"] = "unrecognised"
    if "APPLICATION_NAME" in values and not _scuba_application_allowed(application):
        values["APPLICATION_NAME"] = "unrecognised"
    return {"name": name, "event_parameters": [{"name": key, "value": values[key]} for key in sorted(values)]}


def minimise_scuba_activity(item: Any, event_name: str | None = None) -> dict[str, Any] | None:
    if not isinstance(item, dict):
        return None
    identity = item.get("id")
    timestamp = item.get("event_time", identity.get("time") if isinstance(identity, dict) else None)
    events = item.get("events")
    if _time(timestamp) is None or not isinstance(events, list) or not events:
        return None
    kept = []
    for event in events:
        if not isinstance(event, dict) or not isinstance(name := event.get("name"), str) or not name:
            return None
        if event_name is not None and name != event_name:
            continue  # Reports can include sibling events from the same activity; their streams are queried separately.
        if name not in SCUBA_ADMIN_EVENTS or (record := _setting_event(event)) is None:
            return None
        kept.append(record)
    return {"event_time": timestamp, "events": kept} if kept else None


def _breach_event(event: Any, event_name: str | None) -> dict[str, Any] | None:
    """One pinned breach event reduced to its named parameters, or ``None`` when it is not readable.

    Accepts the Reports shape (``parameters`` with ``value`` or ``multiValue``) and its own minimised shape
    (``event_parameters`` with ``value`` or ``multi_value``), so a saved read minimises to itself.
    """
    if not isinstance(event, dict) or not isinstance(name := event.get("name"), str) or not name:
        return None
    if event_name is not None and name != event_name:
        return {}  # a sibling event of the same activity; its own stream is queried separately
    if name not in _BREACH_EVENT_PARAMETERS:
        return None
    parameters = event.get("event_parameters", event.get("parameters", []))
    if not isinstance(parameters, list):
        return None
    allowed = _BREACH_EVENT_PARAMETERS[name]
    kept: dict[str, Any] = {}
    for parameter in parameters:
        if not isinstance(parameter, dict) or not isinstance(key := parameter.get("name"), str):
            return None
        if key not in allowed:
            continue
        values = parameter.get("multiValue", parameter.get("multi_value"))
        value = parameter.get("value")
        if key in kept or (values is None) == (value is None):
            return None
        if values is None and key in _BREACH_MULTI_VALUE_PARAMETERS and isinstance(value, str):
            values = [part for part in re.split(r"[,\s]+", value) if part]  # a scope list as one delimited string
        if key in _BREACH_MULTI_VALUE_PARAMETERS:
            if (not isinstance(values, list) or not values or len(values) > _BREACH_MULTI_VALUE_LIMIT
                    or not all(isinstance(item, str) and item and len(item) <= _BREACH_VALUE_LIMIT for item in values)):
                return None
            kept[key] = {"name": key, "multi_value": sorted(set(values))}
        elif values is not None or not isinstance(value, str) or not value or len(value) > _BREACH_VALUE_LIMIT or not value.isprintable():
            return None
        else:
            kept[key] = {"name": key, "value": value}
    if not _BREACH_REQUIRED_PARAMETERS[name] <= kept.keys():
        return None
    return {"name": name, "event_parameters": [kept[key] for key in sorted(kept)]}


def minimise_breach_activity(item: Any, event_name: str | None = None) -> dict[str, Any] | None:
    if not isinstance(item, dict):
        return None
    identity = item.get("id")
    timestamp = item.get("event_time", identity.get("time") if isinstance(identity, dict) else None)
    events = item.get("events")
    if _time(timestamp) is None or not isinstance(events, list) or not events:
        return None
    kept = []
    for event in events:
        record = _breach_event(event, event_name)
        if record is None:
            return None
        if record:
            kept.append(record)
    return {"event_time": timestamp, "events": kept} if kept else None


_TOKEN_AUTHORIZE_KEYS = frozenset({"event_time", "client_id", "user_id", "scopes"})
_TOKEN_USER_ID = re.compile(r"[1-9][0-9]{0,39}")
_TOKEN_CLIENT_ID = re.compile(r"[0-9]{1,40}(?:-[A-Za-z0-9_-]{1,120})?(?:\.apps\.googleusercontent\.com)?")
_TOKEN_SCOPE = re.compile(r"https://(?:[A-Za-z0-9-]+\.)*(?:google\.com|googleapis\.com)(?:/[A-Za-z0-9._/-]*)?")


def token_authorize_row(item: Any) -> dict[str, Any] | None:
    """Validate the minimal activity shape used by raw replay and by the normalised rule."""
    if not isinstance(item, dict) or set(item) != _TOKEN_AUTHORIZE_KEYS or _time(item["event_time"]) is None:
        return None
    client_id, user_id, scopes = item["client_id"], item["user_id"], item["scopes"]
    if not isinstance(client_id, str) or not _TOKEN_CLIENT_ID.fullmatch(client_id):
        return None
    # Google can substitute this placeholder for an actor's profile id.
    # https://developers.google.com/workspace/admin/reports/reference/rest/v1/activities/list
    if not isinstance(user_id, str) or not _TOKEN_USER_ID.fullmatch(user_id) or user_id == "105250506097979753968":
        return None
    if not isinstance(scopes, list) or not 0 < len(scopes) <= _BREACH_MULTI_VALUE_LIMIT:
        return None
    if not all(
        isinstance(scope, str) and 0 < len(scope) <= _BREACH_VALUE_LIMIT
        and (scope in {"openid", "email", "profile"} or _TOKEN_SCOPE.fullmatch(scope))
        for scope in scopes
    ):
        return None
    return {**item, "scopes": sorted(set(scopes))}


def _token_authorize_event(
    event: dict[str, Any], allowed: frozenset[str], *, timestamp: Any, user_id: Any,
) -> dict[str, Any] | None:
    parameters = event.get("parameters")
    if not isinstance(parameters, list):
        return None
    values: dict[str, Any] = {}
    for parameter in parameters:
        if not isinstance(parameter, dict) or not isinstance(key := parameter.get("name"), str):
            return None
        if key not in allowed:
            continue
        if key in values:
            return None
        if key == "scope" and set(parameter) == {"name", "multiValue"}:
            values[key] = parameter["multiValue"]
        elif set(parameter) == {"name", "value"} and isinstance(value := parameter["value"], str):
            values[key] = re.split(r"[,\s]+", value.strip()) if key == "scope" else value
        else:
            return None
    return token_authorize_row({
        "event_time": timestamp, "user_id": user_id, "client_id": values.get("client_id"), "scopes": values.get("scope"),
    })


def minimise_token_authorize_activity(item: Any) -> tuple[list[dict[str, Any]], bool]:
    """Keep readable grants, dropping the application display name and actor text."""
    if not isinstance(item, dict):
        return [], False
    if "events" not in item:
        row = token_authorize_row(item)
        return ([row], True) if row is not None else ([], False)
    identity, actor, events = item.get("id"), item.get("actor"), item["events"]
    if not isinstance(identity, dict) or not isinstance(actor, dict) or not isinstance(events, list) or not events:
        return [], False
    _, event_name, allowed = token_authorize_vocabulary()
    rows = []
    readable = True
    for event in events:
        if not isinstance(event, dict) or not isinstance(event.get("name"), str):
            readable = False
        elif event["name"] == event_name:
            row = _token_authorize_event(event, allowed, timestamp=identity.get("time"), user_id=actor.get("profileId"))
            if row is None:
                readable = False
            else:
                rows.append(row)
    return rows, readable and bool(rows)


UNRECOGNISED_SSO_MODE = "unrecognised"


def minimise_scuba_assignment(item: Any) -> dict[str, Any] | None:
    if not isinstance(item, dict):
        return None
    targets = [key for key in ("targetOrgUnit", "targetGroup") if key in item]
    mode = item.get("ssoMode")
    if len(targets) != 1 or not isinstance(mode, str) or mode in ("", "SSO_MODE_UNSPECIFIED"):
        # The API declares SSO_MODE_UNSPECIFIED invalid. Missing or blank mode cannot prove SSO_OFF.
        return None
    if mode not in ("SSO_OFF", "SAML_SSO", "OIDC_SSO", "DOMAIN_WIDE_SAML_IF_ENABLED"):
        # A mode this pin does not know (one Google added) is still a read assignment: it is kept as the fixed marker,
        # so only this target's mode is unknown (as an unknown setting value or event value is), never the whole read.
        mode = UNRECOGNISED_SSO_MODE
    key = targets[0]
    target = item[key]
    prefix = "orgUnits/" if key == "targetOrgUnit" else "groups/"
    if not policy_target(target, prefix) and not (
        key == "targetGroup" and isinstance(target, str) and target.startswith(prefix) and _scuba_group_email(target[len(prefix):])
    ):
        return None
    return {key: target, "ssoMode": mode}


def scuba_read_rows(
    values: Any, collector: str, *, event_name: str | None = None,
) -> tuple[list[dict[str, Any]], bool]:
    if not isinstance(values, list):
        return [], False
    if collector == "google_token_authorize_events":
        kept = []
        readable = True
        for item in values:
            rows, activity_readable = minimise_token_authorize_activity(item)
            kept.extend(rows)
            readable = readable and activity_readable
        return kept, readable
    if collector == "google_setting_events":
        kept = [row for item in values if (row := minimise_scuba_activity(item, event_name)) is not None]
    elif collector == "google_breach_events":
        kept = [row for item in values if (row := minimise_breach_activity(item, event_name)) is not None]
    else:
        kept = [row for item in values if (row := minimise_scuba_assignment(item)) is not None]
    return kept, len(kept) == len(values)


def _utc_event_time(when: Fraction) -> str:
    seconds, nanos = divmod(int(when * 10**9), 10**9)
    whole = datetime.fromtimestamp(seconds, UTC).isoformat().removesuffix("+00:00")
    fraction = f".{nanos:09d}".rstrip("0") if nanos else ""
    return f"{whole}{fraction}Z"


def scuba_event_window(
    section: dict[str, Any], rows: list[dict[str, Any]], *, derive: bool = True,
) -> dict[str, str] | None:
    """Use saved bounds when present, otherwise derive the interval from retained activities.

    ``derive=False`` (the breach read) never takes the oldest event as the start of coverage: without saved bounds
    the window cannot be read and ``None`` comes back.
    """
    times = [_time(row["event_time"]) for row in rows]
    observed = [when for when in times if when is not None]
    if "window_start" in section or "window_end" in section:
        start, end = _time(section.get("window_start")), _time(section.get("window_end"))
        if start is None or end is None or start >= end or any(not start <= when <= end for when in observed):
            return None
    elif not derive:
        return None
    elif observed:
        start, end = min(observed), max(observed)
        if start == end:
            end += Fraction(1, 10**9)  # The projection requires a non-empty interval.
    else:
        return {}
    try:
        return {"window_start": _utc_event_time(start), "window_end": _utc_event_time(end)}
    except (ValueError, OverflowError, OSError):
        return None


def scuba_probe_rows(rows: CollectedRows, collector: str, *, event_name: str | None = None) -> CollectedRows:
    kept, readable = scuba_read_rows(rows, collector, event_name=event_name)
    if readable:
        return rows
    error = PolicyReadError("Google returned unreadable SCuBA evidence.", error_class=POLICY_MALFORMED_ERROR_CLASS)
    if not kept and rows.page_error is None:
        raise error
    return CollectedRows(kept, page_error=rows.page_error or error)


def replay_scuba_payload(collector: str, payload: Any) -> Any:
    """Whitelist the new sections and their metadata before offline evidence reaches the bundle writer."""
    section_name = SCUBA_READ_SECTIONS.get(collector)
    if section_name is None or not isinstance(payload, dict) or not payload:
        return payload
    section = payload.get(section_name)
    values = section.get("value") if isinstance(section, dict) else None
    rows, readable = scuba_read_rows(values, collector)
    out: dict[str, Any] = {"value": rows}
    if collector in EVENT_STREAM_COLLECTORS and isinstance(section, dict):
        window = scuba_event_window(section, rows, derive=collector == "google_setting_events")
        if window is None:
            readable = False
        else:
            out.update(window)
    if collector == "google_breach_events" and isinstance(section, dict):
        # Streams not exactly as the collector writes them are dropped whole: normalisation then reads the section
        # as malformed (not assessed), never as complete.
        streams = breach_streams(section.get("streams"))
        if streams is not None:
            out["streams"] = streams
    if isinstance(section, dict) and section_was_cut(section):
        reason = section.get("truncation_reason")
        out["collection_truncated"] = True
        out["truncation_reason"] = (
            reason if reason in (REASON_OPERATOR_LIMIT, REASON_PAGINATION_FAILED, REASON_PAGINATION_NOT_FOLLOWED)
            else REASON_PAGINATION_NOT_FOLLOWED
        )
    if not readable or (isinstance(section, dict) and (
        "error" in section or "error_class" in section
        or (collector == "google_token_authorize_events" and section.get("status", "ok") != "ok")
        or ("collection_truncated" in section and type(section["collection_truncated"]) is not bool)
        or ("collection_limit_reached" in section and type(section["collection_limit_reached"]) is not bool)
    )):
        out.update(error_class=POLICY_MALFORMED_ERROR_CLASS, error="The saved SCuBA read is incomplete or unreadable.")
    return {section_name: out}


def _scuba_read(
    collector: str, context: dict[str, Any], requests: list[tuple[str, Callable[[], list[dict[str, Any]]]]],
    *, endpoint: str,
) -> CollectorResult:
    coverage: list[dict[str, Any]] = []
    records: list[dict[str, Any]] = []
    section_name = SCUBA_READ_SECTIONS[collector]
    ids = CustomerIds(getattr(context.get("client"), "customer_id", None))
    for name, read in requests:
        rows = _call(collector=collector, name=name, coverage=coverage, log_event=context.get("audit_logger"),
                     func=read, endpoint=endpoint)
        ids.learn(rows)
        kept, readable = scuba_read_rows(rows, collector, event_name=name if collector in EVENT_STREAM_COLLECTORS else None)
        records.extend(kept)
        if not readable and coverage[-1]["status"] == "ok":
            coverage[-1].update(status="partial", error_class=POLICY_MALFORMED_ERROR_CLASS,
                                error="Some SCuBA evidence returned by Google could not be read.")
    # An ID learnt in a later stream can also appear in an earlier target. Revalidate after masking
    # so a withheld target cannot be used as an event placement or a readable SSO assignment.
    safe_records, withheld = ids.evidence(records)
    if withheld:
        records, _ = scuba_read_rows(safe_records, collector)
        coverage.append(withheld_coverage_row(collector))
    section: dict[str, Any] = {"value": records}
    cut = next((row for row in coverage if row.get("collection_truncated") is True), None)
    if cut is not None:
        section.update(collection_truncated=True, truncation_reason=cut["truncation_reason"])
    failures = [row for row in coverage if row["status"] != "ok"]
    if error := next((row for row in failures if row.get("collection_truncated") is not True), None):
        section.update(error_class=error.get("error_class"), error=error.get("error"))
    status = "partial" if failures else "ok"
    return CollectorResult(collector, status, {section_name: section}, len(records), coverage=coverage)


class GoogleSettingEventsCollector:
    name = "google_setting_events"
    description = "Google Workspace admin setting-change events over the full Reports API retention window."
    required_scopes = ("https://www.googleapis.com/auth/admin.reports.audit.readonly",)
    events: tuple[str, ...] = SCUBA_ADMIN_EVENTS

    def run(self, context: dict[str, Any]) -> CollectorResult:
        client = context.get("client")
        requests = [(name, lambda name=name: client.list_admin_setting_events(name)) for name in self.events]
        started = datetime.now(UTC)
        result = _scuba_read(self.name, context, requests, endpoint="activities.list")
        section = result.payload[SCUBA_READ_SECTIONS[self.name]]
        window = scuba_event_window(section, section["value"])
        if window is None:
            result.status = "partial"
            section.update(error_class=POLICY_MALFORMED_ERROR_CLASS, error="The SCuBA event window could not be read.")
        elif window:
            section.update(window)
        else:
            finished = max(datetime.now(UTC), started + timedelta(microseconds=1))
            section.update(window_start=started.isoformat().replace("+00:00", "Z"),
                           window_end=finished.isoformat().replace("+00:00", "Z"))
        return result


class GoogleBreachEventsCollector:
    """Breach-sweep admin events (API client authorisations, admin grants), read-only.

    There is no Admin SDK endpoint that lists domain-wide delegation clients (inference from the Admin SDK
    reference); the authorise and remove events are the only record, so history older than the Reports retention
    (about six months) is invisible. All four streams ask Reports for the same explicit ``startTime`` and
    ``endTime`` and the section records exactly those bounds, never the oldest or newest event; a stream that
    fails or is cut leaves its own coverage gap.
    """

    name = "google_breach_events"
    description = "Google Workspace admin events for domain-wide delegation clients and admin grants (breach sweep)."
    required_scopes = GoogleSettingEventsCollector.required_scopes
    events = BREACH_ADMIN_EVENTS

    def run(self, context: dict[str, Any]) -> CollectorResult:
        client = context.get("client")
        end = datetime.now(UTC).replace(microsecond=0)
        start = end - timedelta(days=BREACH_READ_DAYS)
        bounds = {"start_time": _rfc3339(start), "end_time": _rfc3339(end)}
        requests = [(name, lambda name=name: client.list_admin_setting_events(name, **bounds)) for name in self.events]
        result = _scuba_read(self.name, context, requests, endpoint="activities.list")
        section = result.payload[SCUBA_READ_SECTIONS[self.name]]
        section.update(window_start=bounds["start_time"], window_end=bounds["end_time"])
        # Each stream's own outcome over the shared bounds, so a replay can tell which stream was read in full.
        by_name = {row.get("name"): row for row in result.coverage}
        section["streams"] = [
            {
                "event": name,
                "status": (by_name.get(name) or {}).get("status") or "failed",
                "collection_truncated": (by_name.get(name) or {}).get("collection_truncated") is True,
                "window_start": bounds["start_time"],
                "window_end": bounds["end_time"],
            }
            for name in self.events
        ]
        if scuba_event_window(section, section["value"], derive=False) is None:
            result.status = "partial"
            section.update(error_class=POLICY_MALFORMED_ERROR_CLASS, error="The breach event window could not be read.")
        return result


class GoogleTokenAuthorizeEventsCollector:
    name = "google_token_authorize_events"
    description = "Google Workspace OAuth token authorisations for the breach sweep."
    required_scopes = GoogleSettingEventsCollector.required_scopes

    def run(self, context: dict[str, Any]) -> CollectorResult:
        client = context.get("client")
        end = datetime.now(UTC).replace(microsecond=0)
        span = min(
            timedelta(days=min(window_days(context.get("rule_parameters")), BREACH_READ_DAYS)) + BREACH_COVERAGE_TOLERANCE,
            timedelta(days=BREACH_READ_DAYS),
        )
        bounds = {"start_time": _rfc3339(end - span), "end_time": _rfc3339(end)}
        _, event_name, _ = token_authorize_vocabulary()
        result = _scuba_read(
            self.name, context, [(event_name, lambda: client.list_token_authorize_events(**bounds))],
            endpoint="activities.list",
        )
        section = result.payload[SCUBA_READ_SECTIONS[self.name]]
        section.update(window_start=bounds["start_time"], window_end=bounds["end_time"])
        if scuba_event_window(section, section["value"], derive=False) is None:
            result.status = "partial"
            section.update(error_class=POLICY_MALFORMED_ERROR_CLASS, error="The token authorisation window could not be read.")
        return result


def _rfc3339(when: datetime) -> str:
    return when.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


class GoogleSsoAssignmentsCollector:
    name = "google_sso_assignments"
    description = "Google Workspace Cloud Identity inbound SSO modes and their OU or group targets."
    required_scopes = (INBOUND_SSO_SCOPE,)

    def run(self, context: dict[str, Any]) -> CollectorResult:
        client = context.get("client")
        requests = [("inboundSsoAssignments", lambda: client.list_inbound_sso_assignments())]
        return _scuba_read(self.name, context, requests, endpoint="inboundSsoAssignments.list")


class GoogleDnsPostureCollector:
    name = "google_dns_posture"
    description = "Google Workspace DNS and email authentication posture."
    required_scopes = ("https://www.googleapis.com/auth/admin.directory.domain.readonly",)
    _pinned_selectors = ("google", "selector1", "selector2")
    _extra_selectors = ("s1", "s2", "default", "k1", "mail")

    class _Txt:
        """Keep one validated TXT answer per name for posture and SCuBA evidence."""

        def __init__(self, resolver: Any) -> None:
            self.resolver = resolver
            self.answers: dict[str, list[str]] = {}

        def query(self, name: str, record_type: str) -> list[str]:
            if name not in self.answers:
                detailed = getattr(self.resolver, "query_detailed", None)
                if detailed is None:
                    records = self.resolver.query(name, record_type)
                else:
                    answer = detailed(name, record_type)
                    if not isinstance(answer, DnsAnswer) or answer.outcome not in ("answers", "empty", "nxdomain"):
                        raise DohError("Unreadable DNS TXT response")
                    records = answer.records
                if not isinstance(records, list) or any(not isinstance(record, str) for record in records):
                    raise DohError("Unreadable DNS TXT answers")
                if detailed is not None:
                    if not isinstance(answer.record_types, tuple) or (
                        answer.record_types and (len(answer.record_types) != len(records)
                                                 or any(type(kind) is not int for kind in answer.record_types))
                    ):
                        raise DohError("Unreadable DNS TXT response")
                    if answer.record_types:
                        records = [record for record, kind in zip(records, answer.record_types, strict=True) if kind == 16]
                if detailed is not None and records and answer.outcome != "answers":
                    raise DohError("Unreadable DNS TXT response")
                self.answers[name] = records
            return self.answers[name]

    class _DohSession:
        """Validate Google wire replies before the shared client can discard an invalid answer."""

        class _Response:
            def __init__(self, response: Any) -> None:
                self.response = response

            def raise_for_status(self) -> None:
                self.response.raise_for_status()

            def json(self) -> dict[str, Any]:
                payload = self.response.json()
                if (not isinstance(payload, dict) or type(payload.get("Status")) is not int
                        or type(payload.get("TC", False)) is not bool):
                    raise DohError("Unreadable DNS TXT response")
                answers = payload.get("Answer", [])
                if not isinstance(answers, list):
                    raise DohError("Unreadable DNS TXT response")
                for row in answers:
                    if not isinstance(row, dict) or type(row.get("type")) is not int or not isinstance(row.get("data"), str):
                        raise DohError("Unreadable DNS TXT response")
                    text = row["data"]
                    if row["type"] == 16 and (
                        payload["Status"] == 3
                        or ('"' in text and not re.fullmatch(r'(?:[ \t]*"(?:[^"\\]|\\.)*")+[ \t]*', text))
                    ):
                        raise DohError("Unreadable DNS TXT response")
                return payload

        def __init__(self, session: Any) -> None:
            self.session = session

        def get(self, *args: Any, **kwargs: Any) -> _Response:
            return self._Response(self.session.get(*args, **kwargs))

    @staticmethod
    def _directories(rows: Any) -> tuple[list[dict[str, Any]], dict[str, tuple[bool, bool | None]], bool]:
        """Minimise the Directory rows and identify the verified base domains and aliases.

        Only a name that the Directory calls verified (a true ``verified``) is looked up. One without a readable flag is
        a gap in the list."""
        domains: list[dict[str, Any]] = []
        base: dict[str, tuple[bool, bool | None]] = {}
        aliases: dict[str, tuple[bool, bool | None]] = {}
        if not isinstance(rows, list):
            return domains, base, True
        malformed = not rows
        for row in rows:
            if not isinstance(row, dict):
                malformed = True
                continue
            name = row.get("domainName", row.get("domain"))
            verified, primary = row.get("verified"), row.get("isPrimary")
            if not is_safe_domain_name(name) or type(verified) is not bool or (
                "isPrimary" in row and type(primary) is not bool
            ):
                malformed = True
                continue
            if not verified:
                continue
            name = name.lower()
            base[name] = (False, primary)
            domain_aliases = row.get("domainAliases", [])
            if not isinstance(domain_aliases, list):
                malformed = True
                domain_aliases = []
            kept_aliases = []
            for alias in domain_aliases:
                alias_name = alias.get("domainAliasName") if isinstance(alias, dict) else None
                if not is_safe_domain_name(alias_name) or type(alias.get("verified")) is not bool:
                    malformed = True
                    continue
                if alias["verified"]:
                    alias_name = alias_name.lower()
                    aliases[alias_name] = (True, False)
                    kept_aliases.append({"domainAliasName": alias_name, "verified": True})
            kept = {"domainName": name, "verified": True, "domainAliases": kept_aliases}
            if primary is not None:
                kept["isPrimary"] = primary
            domains.append(kept)
        return domains, base | {name: flags for name, flags in aliases.items() if name not in base}, malformed

    @staticmethod
    def _list_domains(client: Any, top: int | None) -> list[dict[str, Any]]:
        rows = client.list_directory("domains", top=top)
        if not isinstance(rows, list):
            raise PolicyReadError("The Google Workspace domains list is unreadable.",
                                  error_class=POLICY_MALFORMED_ERROR_CLASS)
        return rows

    def _posture(self, domain: str, resolver: _Txt, *, alias: bool) -> dict[str, Any]:
        if alias:
            return {"domain": domain, "dmarc": dmarc_with_tree_walk(domain, resolver)}
        posture = collect_domain_posture(
            domain, resolver, dkim_selectors=self._pinned_selectors, dkim_fallback_selectors=self._extra_selectors,
        )
        if posture.get("resolver_error"):
            return posture
        # An injected posture helper can provide summary-only evidence.
        if "spf" not in posture or "dkim" not in posture:
            return posture
        selectors = dict.fromkeys((*self._pinned_selectors, *posture["dkim"]["selectors_missing"],
                                   *posture["dkim"]["selectors_present"]))
        posture["dkim"]["selectors"] = {
            selector: [record for record in resolver.query(f"{selector}._domainkey.{domain}", "TXT")
                       if record.startswith("v=DKIM1;")]
            for selector in selectors
        }
        posture["spf"]["records"] = [
            record for record in resolver.query(domain, "TXT") if re.match(r"v=spf1(?: |$)", record, re.IGNORECASE)
        ]
        posture["dmarc"] = dmarc_with_tree_walk(domain, resolver)
        return posture

    @staticmethod
    def _resolver_failure(origin: str | None, detail: str) -> str:
        # Keep a bounded status from the transport; free text can repeat a domain, TXT data or the request URL.
        code = re.search(r"\b(?:HTTP |: )([45][0-9]{2})\b", detail)
        rcode = re.search(r": (SERVFAIL|REFUSED|FORMERR|NOTIMP)\Z", detail)
        status = f" ({code[1]})" if code else f" ({rcode[1]})" if rcode else ""
        # Coverage already records the sanitised origin for the gap summary. The error only needs its host.
        host = f" at {origin.removeprefix('https://')}" if origin else ""
        return f"DNS resolver could not answer{host}{status}."

    def run(self, context: dict[str, Any]) -> CollectorResult:
        client = context.get("client")
        top = _context_limit(context)
        domain = context.get("domain")
        resolver = context.get("dns_resolver")
        endpoint = context.get("doh_endpoint")
        if resolver is None:
            # The run's resolver: an explicit endpoint, else AUDITEX_DOH_ENDPOINT, else Cloudflare.
            try:
                endpoint = resolve_doh_endpoint(endpoint)
                resolver = DohClient(endpoint=endpoint)
            except ValueError as exc:
                row = _coverage(self.name, "dohEndpoint", status="failed", item_count=0, duration_ms=0,
                                surface_type="dns", endpoint="doh", error_class="config_error", error=str(exc))
                return CollectorResult(self.name, "partial", {"domains": {"value": []}, "domainPosture": {"value": []}}, 0,
                                       "DNS-over-HTTPS endpoint is not valid", coverage=[row])
        else:
            endpoint = getattr(resolver, "endpoint", endpoint)
        session = getattr(resolver, "session", None)
        if callable(getattr(session, "get", None)):
            # The injected resolver can be shared by other collectors. Only this copy uses strict Google decoding.
            resolver = copy(resolver)
            resolver.session = self._DohSession(session)
        txt = self._Txt(resolver)
        resolver_origin = doh_resolver_display(endpoint)
        log_event: AuditLogger | None = context.get("audit_logger")
        coverage: list[dict[str, Any]] = []
        rows: list[dict[str, Any]] = []
        if client is not None:
            rows = _call(
                collector=self.name,
                name="domains",
                coverage=coverage,
                log_event=log_event,
                endpoint="admin.directory.domains.list",
                func=lambda: self._list_domains(client, top),
            )
            if coverage[0]["status"] == "failed":
                coverage[0]["error"] = "The Google Workspace domains list read failed."
            elif coverage[0].get("error"):
                coverage[0]["error"] = "The Google Workspace domains list could not be read in full."
            if top is not None and len(rows) > top:
                rows = rows[:top]
                record_truncation(coverage[0], list_name="domains", rows=len(rows), limit=top)
                coverage[0]["result_limit"] = top
        elif not domain:
            row = _coverage(self.name, "domains", status="failed", item_count=0, duration_ms=0, error_class="unauthenticated", error="google client unavailable")
            return CollectorResult(self.name, "partial", {"domains": {"value": []}, "domainPosture": {"value": []}}, 0, "Google client unavailable", coverage=[row])
        else:
            rows = [{"domainName": domain, "verified": True, "isPrimary": True}]
        domains, names, malformed = self._directories(rows)
        if malformed and (not coverage or coverage[0]["status"] == "ok"):
            coverage.append(_coverage(
                self.name, "domains", status="partial", item_count=len(domains), duration_ms=0,
                endpoint="admin.directory.domains.list", error_class="malformed_response",
                error="The Google Workspace domains list contains no usable rows or contains unreadable rows.",
            ))

        assessments: list[dict[str, Any]] = []
        for domain_name, (alias, primary) in names.items():
            start = time.perf_counter()
            detail = None
            try:
                posture = self._posture(domain_name, txt, alias=alias)
                detail = posture.get("resolver_error")
            except DohError as exc:
                detail = str(exc) or "DNS read failed"
            error = self._resolver_failure(resolver_origin, detail) if detail else None
            if error:
                posture = {
                    "domain": domain_name,
                    "resolver_error": "DNS resolver could not answer.",
                    **unknown_posture(() if alias else (*self._pinned_selectors, *self._extra_selectors)),
                }
            else:
                posture["resolver_error"] = False
            posture.update(alias=alias, isPrimary=primary)
            assessments.append(posture)
            duration_ms = round((time.perf_counter() - start) * 1000, 2)
            row = _coverage(
                self.name,
                f"posture:{domain_name}",
                status="failed" if error else "ok",
                item_count=1,
                duration_ms=duration_ms,
                surface_type="dns",
                endpoint=f"doh://{domain_name}",
                error_class="dns_resolver_error" if error else None,
                error=error,
            )
            if resolver_origin and error:
                row["doh_endpoint"] = resolver_origin
            coverage.append(row)
        partial = any(row.get("status") != "ok" for row in coverage)
        domain_section: dict[str, Any] = {"value": domains}
        domain_gap = next((row for row in coverage if row["name"] == "domains" and row["status"] != "ok"), None)
        if domain_gap:
            domain_section["status"] = "partial"
            if domain_gap.get("collection_truncated"):
                for key in ("collection_truncated", "truncation_reason", "result_limit"):
                    if key in domain_gap:
                        domain_section[key] = domain_gap[key]
            if not domain_gap.get("collection_truncated") or domain_gap.get("truncation_reason") == REASON_PAGINATION_FAILED:
                domain_section.update(error_class=domain_gap.get("error_class"), error=domain_gap.get("error"))
        elif client is None:
            domain_section.update(status="partial", error_class="incomplete_evidence",
                                  error="Only the supplied domain label was available.")
        return CollectorResult(
            self.name,
            "partial" if partial else "ok",
            {"domains": domain_section, "domainPosture": {"value": assessments}},
            len(domains) + len(assessments),
            coverage=coverage,
        )


def _record_drive_permission_reads(collector: str, drive_files: Any, coverage: list[dict[str, Any]]) -> None:
    """A coverage row for the files whose permissions had to be read one by one, failing where they could not be."""
    errors = [item for item in getattr(drive_files, "permission_errors", None) or [] if isinstance(item, dict)]
    reads = int(getattr(drive_files, "permission_reads", 0) or 0)
    out_of_scope = getattr(drive_files, "permission_out_of_scope", 0)
    out_of_scope = out_of_scope if type(out_of_scope) is int and out_of_scope > 0 else 0
    if not errors and not reads and not out_of_scope:
        return
    error_class = error = None
    status = "ok"
    if errors:
        classes = [str(item.get("error_class") or "client_error") for item in errors]
        error_class = max(sorted(set(classes)), key=classes.count)  # of two equally common classes, the first by name
        status = "failed" if not reads else "partial"
        # Error classes only: a request error names the file's id and the request URL.
        error = (
            f"Sharing of {len(errors)} of {len(errors) + reads} Drive files (shared-drive items or files the subject "
            f"cannot share) could not be read, so their exposure is unknown ({', '.join(sorted(set(classes)))})."
        )
    row = _coverage(
        collector,
        "drivePermissions",
        status=status,
        item_count=reads,
        duration_ms=0,
        endpoint="drive.permissions.list",
        error_class=error_class,
        error=error,
        subject_scoped=SUBJECT_SCOPE_ADMIN,
    )
    if out_of_scope:
        # A count only: files owned wholly outside the tenant are not its sharing exposure (drive_scope).
        row["out_of_scope_files"] = out_of_scope
    coverage.append(row)


def mark_shared_drives_read(row: dict[str, Any]) -> None:
    """The shared drive list has a token of its own: it proves no scope of the other Drive reads, and a refused token
    lacks exactly its own scope."""
    row["authenticated_read"] = False
    if row.get("status") == "failed" and is_token_refusal(row.get("error")):
        row["missing_permissions"] = [SHARED_DRIVES_SCOPE]


class GoogleDrivePostureCollector:
    name = "google_drive_posture"
    description = (
        "Google Drive metadata, shared drive inventory, and sharing exposure as the delegated admin subject "
        "sees it (not tenant-wide). Does not read file content."
    )
    required_scopes = ("https://www.googleapis.com/auth/drive.metadata.readonly",)
    # Listed in the scope inventory, but never on the token of the file and permission reads: the shared drive list and
    # the domains list are each read on a token of their own (client.list_shared_drives,
    # drive_scope.read_tenant_domains). Without the first the shared drives are a coverage gap; without the second every
    # file stays in scope.
    optional_scopes = (SHARED_DRIVES_SCOPE, DOMAIN_SCOPE)
    optional_scope_notes = {SHARED_DRIVES_SCOPE: SHARED_DRIVES_SCOPE_NOTE, DOMAIN_SCOPE: DOMAIN_SCOPE_NOTE}
    # An OAuth sign-in has one token for every read, so it asks for the shared drive scope with the required ones.
    oauth_scopes = (SHARED_DRIVES_SCOPE,)

    def run(self, context: dict[str, Any]) -> CollectorResult:
        client = context.get("client")
        top = _context_limit(context)
        coverage: list[dict[str, Any]] = []
        log_event: AuditLogger | None = context.get("audit_logger")
        if client is None:
            row = _coverage(self.name, "client", status="failed", item_count=0, duration_ms=0, error_class="unauthenticated", error="google client unavailable")
            return CollectorResult(self.name, "partial", {}, 0, "Google client unavailable", coverage=[row])
        file_limit, sampled = _stream_limit(top)
        drive_files = _call(
            collector=self.name,
            name="driveFiles",
            coverage=coverage,
            log_event=log_event,
            endpoint="drive.files.list",
            func=lambda: client.list_drive_files(top=file_limit, tenant_domains=lambda: read_tenant_domains(client)),
            bounded_sample=sampled,
            subject_scoped=SUBJECT_SCOPE_ADMIN,
        )
        _record_drive_permission_reads(self.name, drive_files, coverage)
        shared_drives = _call(
            collector=self.name,
            name="sharedDrives",
            coverage=coverage,
            log_event=log_event,
            endpoint="drive.drives.list",
            func=lambda: client.list_shared_drives(top=top),
            subject_scoped=SUBJECT_SCOPE_ADMIN,
        )
        mark_shared_drives_read(coverage[-1])
        partial = any(row.get("status") != "ok" for row in coverage)
        return CollectorResult(
            self.name,
            "partial" if partial else "ok",
            {"driveFiles": {"value": drive_files}, "sharedDrives": {"value": shared_drives}},
            len(drive_files) + len(shared_drives),
            coverage=coverage,
        )


class GoogleGroupsSettingsCollector:
    name = "google_groups_settings"
    description = "Google Groups settings exposure such as external membership and public posting."
    required_scopes = (
        "https://www.googleapis.com/auth/apps.groups.settings",
        "https://www.googleapis.com/auth/admin.directory.group.readonly",
    )

    def run(self, context: dict[str, Any]) -> CollectorResult:
        client = context.get("client")
        top = _context_limit(context)
        coverage: list[dict[str, Any]] = []
        log_event: AuditLogger | None = context.get("audit_logger")
        if client is None:
            row = _coverage(self.name, "client", status="failed", item_count=0, duration_ms=0, error_class="unauthenticated", error="google client unavailable")
            return CollectorResult(self.name, "partial", {}, 0, "Google client unavailable", coverage=[row])
        groups = _directory_list(
            self.name, "groups", context, coverage, lambda: client.list_directory("groups", top=top)
        )
        settings_rows: list[dict[str, Any]] = []
        settings_errors: list[dict[str, Any]] = []
        failures = _RepeatedFailure()
        for position, group in enumerate(groups[:top], start=1):
            group_email = str(group.get("email") or group.get("id") or "")
            if not group_email:
                continue
            settings = _call(
                collector=self.name,
                name=f"groupSettings:{group_email}",
                coverage=coverage,
                log_event=log_event,
                endpoint="groupssettings.groups.get",
                func=lambda group_email=group_email: [client.get_group_settings(group_email)],
            )
            coverage_row = next((row for row in reversed(coverage) if row.get("name") == f"groupSettings:{group_email}"), None)
            if isinstance(coverage_row, dict) and coverage_row.get("status") != "ok":
                settings_errors.append(
                    {
                        "email": group_email,
                        "error_class": coverage_row.get("error_class"),
                        "error": coverage_row.get("error"),
                    }
                )
            for row in settings:
                settings_rows.append({"email": group_email, **row})
            if failures.stop(coverage_row):
                failures.record(coverage, self.name, "groupSettingsFanout", total=len(groups[:top]), attempted=position,
                                scope="Group settings, one read per group")
                break
        partial = any(row.get("status") != "ok" for row in coverage)
        return CollectorResult(
            self.name,
            "partial" if partial else "ok",
            {"groupSettings": {"value": settings_rows}, "groupSettingsErrors": {"value": settings_errors}},
            len(settings_rows) + len(settings_errors),
            coverage=coverage,
        )


# Two parents (calendars, groups) that share the one id their child rows (ACLs, members, settings) join them by: the
# children cannot be told apart, so that id's read is incomplete, never silently merged or counted twice (GWS-R4).
SHARED_PARENT_ERROR_CLASS = "malformed_response"
SHARED_CALENDAR_ERROR = "Two or more calendars share this calendar id, so its ACL rows cannot be told apart."
SHARED_GROUP_ERROR = "Two or more Directory groups share this group address, so its {rows} cannot be told apart."


def calendar_resource_address(resource: dict[str, Any]) -> str:
    """The calendar id a calendar resource's ACL is read under: its address, as a room's calendar is listed."""
    return str(resource.get("resourceEmail") or resource.get("id") or resource.get("resourceId") or "")


def _parent_identity(row: dict[str, Any], *fields: str) -> tuple[str, str]:
    """A parent's stable identity: its first stable id field, else its whole content (a row with no id at all)."""
    for name in fields:
        if row.get(name) not in (None, ""):
            return name, str(row[name])
    return "row", json.dumps(row, sort_keys=True, ensure_ascii=False, default=str, separators=(",", ":"))


def shared_calendar_ids(resources: Any, calendars: Any) -> list[str]:
    """Calendar ids that two or more different calendars share once the two inventories are reconciled (GWS-R4).

    A room is listed both as a calendar resource and, under its address, as a calendar: those two entries are one
    calendar. Resources are told apart by their stable resource id, so two reads of one resource are one calendar
    whatever else differs. Calendar-list entries carry only the id itself, so two different entries under one id
    are two calendars and an identical repeat is one. The id is an opaque join key, compared exactly (GWS-R1)."""
    by_resource: dict[str, set[tuple[str, str]]] = {}
    by_entry: dict[str, set[tuple[str, str]]] = {}
    for resource in resources if isinstance(resources, list) else []:
        if isinstance(resource, dict) and (address := calendar_resource_address(resource)):
            by_resource.setdefault(address, set()).add(_parent_identity(resource, "resourceId"))
    for calendar in calendars if isinstance(calendars, list) else []:
        if isinstance(calendar, dict) and calendar.get("id") not in (None, ""):
            by_entry.setdefault(str(calendar["id"]), set()).add(_parent_identity(calendar))
    return sorted(
        calendar_id for calendar_id in by_resource.keys() | by_entry.keys()
        if max(len(by_resource.get(calendar_id, ())), len(by_entry.get(calendar_id, ()))) > 1
    )


def shared_group_addresses(groups: Any) -> list[str]:
    """Group addresses that two or more Directory groups with different stable ids share (GWS-R4).

    Members and settings join their group only by this address (as the collectors read them). Two reads of one group
    (one Directory id) are one group, whatever else differs, such as a member count."""
    owners: dict[str, set[tuple[str, str]]] = {}
    for group in groups if isinstance(groups, list) else []:
        if isinstance(group, dict) and (address := str(group.get("email") or group.get("id") or "")):
            owners.setdefault(address, set()).add(_parent_identity(group, "id"))
    return sorted(address for address, identities in owners.items() if len(identities) > 1)


class GoogleCalendarPostureCollector:
    name = "google_calendar_posture"
    description = (
        "Google Calendar resource inventory (tenant-wide) and calendar ACL sharing posture as the delegated admin "
        "subject sees it (not tenant-wide). Does not read event content."
    )
    required_scopes = (
        "https://www.googleapis.com/auth/admin.directory.resource.calendar.readonly",
        "https://www.googleapis.com/auth/calendar.calendarlist.readonly",
        "https://www.googleapis.com/auth/calendar.acls.readonly",
    )

    def run(self, context: dict[str, Any]) -> CollectorResult:
        client = context.get("client")
        top = _context_limit(context)
        coverage: list[dict[str, Any]] = []
        log_event: AuditLogger | None = context.get("audit_logger")
        if client is None:
            row = _coverage(self.name, "client", status="failed", item_count=0, duration_ms=0, error_class="unauthenticated", error="google client unavailable")
            return CollectorResult(self.name, "partial", {}, 0, "Google client unavailable", coverage=[row])

        resources = _call(
            collector=self.name,
            name="calendarResources",
            coverage=coverage,
            log_event=log_event,
            endpoint="admin.directory.resources.calendars.list",
            func=lambda: client.list_calendar_resources(top=top),
        )
        calendars = _call(
            collector=self.name,
            name="calendars",
            coverage=coverage,
            log_event=log_event,
            endpoint="calendar.calendarList.list",
            func=lambda: client.list_calendar_list(top=top),
            subject_scoped=SUBJECT_SCOPE_ADMIN,
        )
        calendar_ids: list[str] = []
        for calendar in calendars[:top]:
            calendar_id = str(calendar.get("id") or "")
            if calendar_id and calendar_id not in calendar_ids:
                calendar_ids.append(calendar_id)
        for resource in resources[:top]:
            calendar_id = calendar_resource_address(resource)
            if calendar_id and calendar_id not in calendar_ids:
                calendar_ids.append(calendar_id)
        # An id two calendars share is read once (the API names a calendar only by its id), and its ACLs cannot be
        # given to either: the read stays visibly incomplete for that id (GWS-R4).
        shared = set(shared_calendar_ids(resources[:top], calendars[:top]))

        if top is not None and len(calendar_ids) > top:
            coverage.append(
                fanout_gap_row(
                    self.name,
                    "calendarAclsFanout",
                    total=len(calendar_ids),
                    expanded=top,
                    limit=top,
                    scope="Calendar ACLs, one read per calendar",
                )
            )

        acl_rows: list[dict[str, Any]] = []
        acl_errors: list[dict[str, Any]] = []
        for calendar_id in calendar_ids[:top]:
            acls = _call(
                collector=self.name,
                name=f"calendarAcls:{calendar_id}",
                coverage=coverage,
                log_event=log_event,
                endpoint="calendar.acl.list",
                func=lambda calendar_id=calendar_id: client.list_calendar_acl(calendar_id, top=top),
                subject_scoped=SUBJECT_SCOPE_ADMIN,
            )
            coverage_row = next((row for row in reversed(coverage) if row.get("name") == f"calendarAcls:{calendar_id}"), None)
            if calendar_id in shared and isinstance(coverage_row, dict) and coverage_row.get("status") == "ok":
                coverage_row.update(status="partial", error_class=SHARED_PARENT_ERROR_CLASS, error=SHARED_CALENDAR_ERROR)
            if isinstance(coverage_row, dict) and coverage_row.get("status") != "ok":
                acl_errors.append(
                    {
                        "calendarId": calendar_id,
                        "error_class": coverage_row.get("error_class"),
                        "error": coverage_row.get("error"),
                    }
                )
            for acl in acls:
                acl_rows.append({"calendarId": calendar_id, **acl})

        partial = any(row.get("status") != "ok" for row in coverage)
        return CollectorResult(
            self.name,
            "partial" if partial else "ok",
            {
                "calendarResources": {"value": resources},
                "calendars": {"value": calendars},
                "calendarAcls": {"value": acl_rows},
                "calendarAclsErrors": {"value": acl_errors},
            },
            len(resources) + len(calendars) + len(acl_rows) + len(acl_errors),
            coverage=coverage,
        )


# The list reads whose gap a collector's raw section must carry: ``collector -> {read: raw section}``, where a fan-out
# read is named by its prefix (``oauthGrants`` for every ``oauthGrants:<user>`` read). A live run keeps the rows of a list that
# failed, was cut or held rows it could not read, and records the gap on the coverage ledger; the raw section then
# carries the same marker, so an offline replay, compare or drift of those raw sections sees the read as incomplete
# (LIVE-FIX-6 B1a). The policies, SCuBA-read and DNS posture collectors write their own markers.
RAW_SECTION_READS: dict[str, dict[str, str]] = {
    "google_directory": {
        name: name
        for name in ("users", "groups", "domains", "orgUnits", "roles", "roleAssignments", "groupMembers", "oauthGrants")
    } | {"groupMembersFanout": "groupMembers", "oauthGrantsFanout": "oauthGrants"},
    "google_reports": {f"{app}Activities": f"{app}Activities" for app in GoogleReportsCollector.applications},
    "google_alert_center": {"alerts": "alerts"},
    # The users list is the set of mailboxes to read: a gap in it is a gap in the mailbox settings. So are the
    # mailboxes past the fan-out limit, and a mailbox whose read left no row.
    "google_gmail_settings": {
        "users": "mailboxSettings", "mailboxSettingsFanout": "mailboxSettings", "mailboxSettings": "mailboxSettings",
    },
    "google_devices": {"mobileDevices": "mobileDevices", "chromeosDevices": "chromeosDevices"},
    # A file whose permissions could not be read has unknown sharing: the file list is incomplete evidence.
    "google_drive_posture": {"driveFiles": "driveFiles", "drivePermissions": "driveFiles", "sharedDrives": "sharedDrives"},
    "google_groups_settings": {
        "groups": "groupSettings", "groupSettings": "groupSettings", "groupSettingsFanout": "groupSettings",
    },
    "google_calendar_posture": {
        "calendarResources": "calendarResources", "calendars": "calendars", "calendarAcls": "calendarAcls",
        "calendarAclsFanout": "calendarAcls",
    },
}


def _mailbox_row_kept(name: str, payload: dict[str, Any]) -> bool:
    """Whether the payload holds the mailbox a ``mailboxSettings:<user>`` read names. A kept row carries its own read
    errors, which a replay reads per mailbox."""
    read, _, subject = name.partition(":")
    if read != "mailboxSettings" or not subject:
        return False
    section = payload.get("mailboxSettings")
    rows = section.get("value") if isinstance(section, dict) else None
    subjects = {subject, UNREADABLE_MAILBOX} if subject == "unknown" else {subject}
    return isinstance(rows, list) and any(isinstance(row, dict) and row.get("userEmail") in subjects for row in rows)


def mark_incomplete_sections(collector: str, payload: Any, coverage: Any) -> Any:
    """``payload`` with each raw section of a failed, cut or partly read list marked as such (a copy when changed).

    A cut list (``collection_truncated``) gets the cut marker with its reason and limit; a read that failed, or was
    cut by a page error or an unreadable row (``pagination_failed``), also gets ``error_class`` and a fixed ``error``
    (the class only, never the read's own text). The markers are the ones :func:`replay_coverage_rows` and the
    normaliser read, so a replay records the same gap. A section that already carries a marker keeps it. A list cut at
    the collector's own sample bound is not a gap: it gets ``bounded_sample`` and its limit only.
    """
    reads = RAW_SECTION_READS.get(collector)
    if not reads or not isinstance(payload, dict) or not isinstance(coverage, list):
        return payload
    out = dict(payload)
    for row in coverage:
        if not isinstance(row, dict) or row.get("collector", collector) != collector:
            continue
        section_name = reads.get(str(row.get("name") or "").split(":", 1)[0])
        section = out.get(section_name) if section_name else None
        cut = row.get("collection_truncated") is True
        if isinstance(section, dict) and row.get("status") == "ok" and not cut and row.get("bounded_sample") is True:
            limit = row.get("result_limit")
            out[section_name] = {
                "collection_truncated": False, **section, "bounded_sample": True,
                **({"result_limit": limit} if type(limit) is int and limit > 0 else {}),
            }
            continue
        if not isinstance(section, dict) or (row.get("status") == "ok" and not cut):
            continue
        if _mailbox_row_kept(str(row.get("name") or ""), payload):
            continue
        section = out[section_name] = dict(section)
        section["status"] = "partial"
        if cut and section.get("collection_truncated") is not True:
            section["collection_truncated"] = True
            section["truncation_reason"] = str(row.get("truncation_reason") or REASON_UNKNOWN)
            limit = row.get("result_limit") or row.get("fanout_limit")
            if type(limit) is int and limit > 0:
                section["result_limit"] = limit
        if (not cut or row.get("truncation_reason") == REASON_PAGINATION_FAILED) and not section.get("error_class"):
            error_class = str(row.get("error_class") or "client_error")
            section["error_class"] = error_class
            section["error"] = f"{section_name}: a read of this list failed or could not be read in full ({error_class})."
    return out


# The sections each collector's live run records: what an offline replay checks a sample against, so a collector the
# sample holds but delivered none of (``{}``, ``null``, a list) replays as the failed read it is and not as ``ok``.
COLLECTOR_SECTIONS: dict[str, tuple[str, ...]] = {
    "google_directory": ("users", "groups", "domains", "roles", "roleAssignments", "groupMembers", "orgUnits", "oauthGrants"),
    "google_reports": ("loginActivities", "adminActivities"),
    "google_alert_center": ("alerts",),
    "google_policies": ("twoStepVerificationPolicies", "policySettings"),
    **{collector: (section,) for collector, section in SCUBA_READ_SECTIONS.items()},
    "google_gmail_settings": ("mailboxSettings",),
    "google_devices": ("mobileDevices", "chromeosDevices"),
    "google_dns_posture": ("domains", "domainPosture"),
    "google_drive_posture": ("driveFiles", "sharedDrives"),
    "google_groups_settings": ("groupSettings",),
    "google_calendar_posture": ("calendarResources", "calendars", "calendarAcls"),
}

REGISTRY = {
    "google_directory": GoogleDirectoryCollector(),
    "google_reports": GoogleReportsCollector(),
    "google_alert_center": GoogleAlertCenterCollector(),
    "google_policies": GooglePoliciesCollector(),
    "google_setting_events": GoogleSettingEventsCollector(),
    "google_sso_assignments": GoogleSsoAssignmentsCollector(),
    "google_breach_events": GoogleBreachEventsCollector(),
    "google_gmail_settings": GoogleGmailSettingsCollector(),
    "google_devices": GoogleDevicesCollector(),
    "google_dns_posture": GoogleDnsPostureCollector(),
    "google_drive_posture": GoogleDrivePostureCollector(),
    "google_groups_settings": GoogleGroupsSettingsCollector(),
    "google_calendar_posture": GoogleCalendarPostureCollector(),
    "google_token_authorize_events": GoogleTokenAuthorizeEventsCollector(),
}

DEFAULT_ORDER = tuple(REGISTRY.keys())

PRESETS = {
    "core-security": (
        "google_directory",
        "google_reports",
        "google_alert_center",
        "google_policies",
        "google_setting_events",
        "google_sso_assignments",
        "google_gmail_settings",
        "google_devices",
        "google_dns_posture",
    ),
    "breach-sweep": ("google_directory", "google_gmail_settings", "google_reports", "google_breach_events",
                     "google_token_authorize_events"),
    "everything": tuple(REGISTRY.keys()),
    "identity": ("google_directory", "google_reports", "google_alert_center", "google_policies",
                 "google_setting_events", "google_sso_assignments"),
    "mail": ("google_directory", "google_gmail_settings", "google_dns_posture"),
    "collaboration": ("google_directory", "google_drive_posture", "google_groups_settings", "google_calendar_posture"),
}
