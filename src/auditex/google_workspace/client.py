from __future__ import annotations

import json
import re
import ssl
import time
from collections import Counter, OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, replace
from typing import Any

from azure_tenant_audit.collection_gaps import (
    REASON_PAGINATION_NOT_FOLLOWED,
)
from azure_tenant_audit.data_minimisation import (
    POLICY_TYPE_PATTERN,
    POLICY_UNIT_ID,
    gmail_mailbox_identifier,
    minimise_gmail_settings,
)

from .auth import (
    GMAIL_SETTINGS_SCOPES,
    INBOUND_SSO_SCOPE,
    POLICIES_SCOPE,
    token_request,
    user_delegated_credentials,
)
from .customer_id import learn_response_customer_ids, withhold_request_customer_ids
from .drive_scope import SHARED_DRIVES_SCOPE, owned_outside, owner_domains

# Per-user services kept at once. The Gmail collector reads one user at a time, so a few are enough;
# the bound keeps a 10,000-user run from holding 10,000 discovery clients.
SUBJECT_SERVICE_CACHE_SIZE = 8

# Cloud Identity Policy API filter: an allow-list of the setting-type service prefixes the SCuBA Google Workspace
# baselines read, plus the exact Takeout and system alert types they read. It is a CEL string, and CEL needs the
# regex escape written as two backslashes (the API's own examples read ``gmail\\..*``), so the filter sends
# two backslashes before every dot. ``settings/rule.dlp`` is never requested: DLP rule bodies can hold sensitive
# patterns, so ``rule`` is not a prefix and only ``rule.system_defined_alerts`` is named in full. Every
# ``security.two_step_verification_*`` policy matches, so the 2-step verification read is a subset of this one.
_POLICY_SETTINGS_FILTER = "setting.type.matches('" + POLICY_TYPE_PATTERN.replace("\\", "\\\\") + "')"

# The widened policies read takes no operator ``--top``: a SCuBA setting cut off by a row limit would be unknown, and
# the 2-step verification subset used to finish whatever ``--top`` said. This internal cap only stops a runaway read;
# a read cut at it comes back marked as cut at the collector's safety cap, and the collector records it as incomplete.
POLICY_SETTINGS_ROW_CAP = 20_000
SCUBA_EVENT_LIMIT = 20_000
# Union of ScubaGoggles v1.1.0 provider.py EVENTS, excluding the unfiltered "all" request.
SCUBA_ADMIN_EVENTS = (
    "ALLOW_SERVICE_FOR_OAUTH2_ACCESS",
    "BLOCK_ALL_THIRD_PARTY_API_ACCESS",
    "CHANGE_APPLICATION_SETTING",
    "CHANGE_DOCS_SETTING",
    "CHANGE_EMAIL_SETTING",
    "CHANGE_GMAIL_SETTING",
    "CREATE_APPLICATION_SETTING",
    "DELETE_APPLICATION_SETTING",
    "DISALLOW_SERVICE_FOR_OAUTH2_ACCESS",
    "SIGN_IN_ONLY_THIRD_PARTY_API_ACCESS",
    "SYSTEM_DEFINED_RULE_UPDATED",
    "TOGGLE_CAA_ENABLEMENT",
    "TOGGLE_SERVICE_ENABLED",
    "TRUST_DOMAIN_OWNED_OAUTH2_APPS",
    "UNBLOCK_ALL_THIRD_PARTY_API_ACCESS",
    "UNTRUST_DOMAIN_OWNED_OAUTH2_APPS",
)
# Breach-sweep admin event streams (Reports API admin activity events; read-only, one pinned stream each).
BREACH_ADMIN_EVENTS = (
    "AUTHORIZE_API_CLIENT_ACCESS",
    "REMOVE_API_CLIENT_ACCESS",
    "GRANT_ADMIN_PRIVILEGE",
    "ASSIGN_ROLE",
)


def token_authorize_vocabulary() -> tuple[str, str, frozenset[str]]:
    """Pin the Reports application, event and parameters.

    https://developers.google.com/workspace/admin/reports/v1/appendix/activity/token#authorize
    """
    return "token", "authorize", frozenset({"client_id", "app_name", "scope"})


# Further bounds on the policies read: a read that needs more requests than this or repeats a page cursor is stopped
# there and marked incomplete.
POLICY_PAGE_BUDGET = 1_000
# The longest page cursor accepted; a longer one is a page that cannot be read.
POLICY_CURSOR_MAX = 4_096
# Error class of a policies read whose answer could not be read: a malformed page or no policies at all.
POLICY_MALFORMED_ERROR_CLASS = "malformed_response"


def _policy_error_reasons() -> frozenset[str]:
    """Structured API reasons that may be named in a policies read error. Any other reason text is not copied: a
    reason field is free text as far as this client can tell."""
    # Google's reason words stay values in a call, not a module-level constant, so none becomes a product field
    # name the shareable redaction keeps (``output_redaction._D5_FIELD_NAMES``, DEC-171).
    return frozenset((
        "badRequest",
        "invalid",
        "invalidParameter",
        "required",
        "notFound",
        "forbidden",
        "insufficientPermissions",
        "accessNotConfigured",
        "authError",
        "unauthorized",
        "domainPolicy",
        "failedPrecondition",
        "rateLimitExceeded",
        "userRateLimitExceeded",
        "quotaExceeded",
        "dailyLimitExceeded",
        "backendError",
        "internalError",
        "INVALID_ARGUMENT",
        "FAILED_PRECONDITION",
        "NOT_FOUND",
        "PERMISSION_DENIED",
        "UNAUTHENTICATED",
        "RESOURCE_EXHAUSTED",
        "RATE_LIMIT_EXCEEDED",
        "INTERNAL",
        "UNAVAILABLE",
        "SERVICE_DISABLED",
        "ACCESS_TOKEN_SCOPE_INSUFFICIENT",
        "USER_PROJECT_DENIED",
        "BILLING_DISABLED",
        "CONSUMER_INVALID",
    ))


POLICY_ERROR_REASONS = _policy_error_reasons()

# Fields read from the device lists. Naming them keeps the telemetry the FULL projection also returns
# (installed apps, recent users, active time ranges, disk and CPU reports) out of the bundle.
_MOBILE_DEVICE_FIELDS = (
    "nextPageToken,mobiledevices("
    "resourceId,deviceId,email,model,os,type,status,lastSync,"
    "deviceCompromisedStatus,encryptionStatus,devicePasswordStatus,securityPatchLevel,releaseVersion)"
)
# Group members: only the fields the audit reads, since a large domain has hundreds of thousands of rows.
_MEMBER_FIELDS = "nextPageToken,members(id,email,role,type,status)"
_CHROMEOS_DEVICE_FIELDS = (
    "nextPageToken,chromeosdevices("
    "deviceId,serialNumber,status,lastSync,annotatedUser,model,osVersion,platformVersion,bootMode,"
    "orgUnitPath,autoUpdateThrough,autoUpdateExpiration,supportEndDate,lastEnrollmentTime)"
)


# Users: only the fields the audit reads. Recovery e-mail and phone, phones, addresses and notes are never received.
_USER_FIELDS = (
    "nextPageToken,users("
    "id,primaryEmail,name/fullName,isAdmin,isDelegatedAdmin,suspended,archived,"
    "isEnrolledIn2Sv,isEnforcedIn2Sv,lastLoginTime,creationTime,orgUnitPath,aliases,nonEditableAliases)"
)


# Groups, calendars and calendar resources: their free-text descriptions can hold phone numbers or access codes that no
# rule reads, so they are never received.
_GROUP_FIELDS = "nextPageToken,groups(id,email,name,directMembersCount)"
_CALENDAR_LIST_FIELDS = "nextPageToken,items(id,summary,accessRole,primary,hidden,deleted)"
_CALENDAR_RESOURCE_FIELDS = (
    "nextPageToken,items("
    "resourceId,resourceName,resourceEmail,resourceType,resourceCategory,capacity,buildingId,floorName)"
)
# Report activities: when, who and which event. Only the login rules read parameters, so only that log returns them.
_ACTIVITY_FIELDS = "nextPageToken,items(id(time,uniqueQualifier),actor(email),events(name))"
_LOGIN_ACTIVITY_FIELDS = (
    "nextPageToken,items(id(time,uniqueQualifier),actor(email),events(name,parameters(name,value,boolValue)))"
)


_DRIVE_PERMISSION_FIELDS = "id,type,role,emailAddress,domain,allowFileDiscovery,deleted"


# Gmail settings masks omit vacation text and signatures. Filter query is used in memory for security-sender matching.
GMAIL_VACATION_FIELDS = "enableAutoReply,restrictToContacts,restrictToDomain,startTime,endTime"
GMAIL_SEND_AS_FIELDS = (
    "sendAs(sendAsEmail,displayName,replyToAddress,isPrimary,isDefault,treatAsAlias,verificationStatus)"
)
GMAIL_FILTERS_FIELDS = (
    "filter(id,action(forward,addLabelIds,removeLabelIds),criteria(from,to,query,hasAttachment,excludeChats,size,sizeComparison))"
)


# Field masks: the payload `data` (message snippets, subjects) and the free-text group settings are never received.
ALERT_FIELDS = "nextPageToken,alerts(alertId,type,source,createTime,startTime,endTime,deleted,customerId,metadata)"
GROUP_SETTING_FIELDS = (
    "email,allowExternalMembers,whoCanJoin,whoCanPostMessage,messageModerationLevel,"
    "whoCanViewMembership,whoCanViewGroup"
)


# The settings each mailbox read makes; a failed one is kept in the payload as ``<name>_error``.
GMAIL_SETTING_NAMES: tuple[str, ...] = (
    "autoForwarding", "filters", "forwardingAddresses", "sendAs", "imap", "pop", "vacation", "delegates",
)
# The shape the collector keeps each setting in: a list for the list reads, an object for the single reads.
GMAIL_SETTING_SHAPES: dict[str, type] = {
    "autoForwarding": dict, "filters": list, "forwardingAddresses": list, "sendAs": list,
    "imap": dict, "pop": dict, "vacation": dict, "delegates": list,
}


def gmail_setting_malformed(payload: dict[str, Any], name: str) -> bool:
    """Whether a mailbox row carries setting ``name`` or its read error (``<name>_error``) in a shape the collector
    never writes (R3). Such a setting is reported as a malformed read and never evaluated."""
    if name in payload and not isinstance(payload[name], GMAIL_SETTING_SHAPES[name]):
        return True
    return f"{name}_error" in payload and not isinstance(payload[f"{name}_error"], dict)


def gmail_skipped_settings(payload: dict[str, Any]) -> tuple[set[str], bool]:
    """The settings a mailbox row says were not read (``skippedSettings``) and whether that list is readable. A list
    in a shape the collector never writes is ignored (R3): every setting then counts as attempted."""
    raw = payload.get("skippedSettings", [])
    readable = isinstance(raw, list) and all(isinstance(name, str) for name in raw)
    return (set(raw) if readable else set()), readable


def gmail_setting_observed(payload: dict[str, Any], name: str) -> bool:
    """Whether setting ``name`` of a mailbox row was actually read: not named in a readable ``skippedSettings``,
    present in the collector's shape and carrying no read error, failed or malformed. Coverage counts and findings
    evaluate only observed settings, so a value beside a failed read or a skipped one is never promoted to a finding
    (2.1.3 review finding 4)."""
    if name in gmail_skipped_settings(payload)[0] or name not in payload or gmail_setting_malformed(payload, name):
        return False
    error = payload.get(f"{name}_error")
    return not (isinstance(error, dict) and error)


def gmail_setting_malformed_error(name: str) -> dict[str, str]:
    """The read error a malformed setting is recorded with."""
    return {"error_class": "malformed_response", "error": f"The Gmail {name} setting has a malformed shape; it was not evaluated."}


# A user with no Gmail service (no Gmail licence, or Gmail off for the user) answers every settings read with HTTP 400
# ``failedPrecondition`` "Mail service not enabled". That mailbox does not exist: it is recorded as not applicable.
GMAIL_SERVICE_NOT_ENABLED = "not_enabled"
GMAIL_NOT_APPLICABLE_REASON = "mail_service_not_enabled"
_GMAIL_NOT_ENABLED_TEXT = "Mail service not enabled"


def gmail_mail_service_not_enabled(payload: Any) -> bool:
    """Whether a mailbox row is exactly the not-applicable marker: a mailbox identifier
    (:func:`gmail_mailbox_identifier`) in ``userEmail`` and ``mailService: not_enabled``, nothing else."""
    return (isinstance(payload, dict) and set(payload) == {"userEmail", "mailService"}
            and payload["mailService"] == GMAIL_SERVICE_NOT_ENABLED and gmail_mailbox_identifier(payload["userEmail"]))


def _gmail_not_enabled_error(exc: Exception) -> bool:
    """HTTP 400 whose top-level message and every structured error are Google's "Mail service not enabled", each
    structured error with the reason ``failedPrecondition`` beside that message. Anything else (another message, a
    reason paired with another message, no structured error) is an ordinary failure, left visible."""
    status = getattr(getattr(exc, "resp", None), "status", None) or getattr(exc, "status_code", None)
    if status != 400:
        return False
    entries: list[Any] = []
    messages: list[Any] = []
    details = getattr(exc, "error_details", None)
    if isinstance(details, list):
        entries.extend(details)
    elif details is not None and details != "":
        return False
    reason = getattr(exc, "reason", None)
    if reason is not None:
        messages.append(reason)
    content = getattr(exc, "content", None)
    if isinstance(content, (bytes, str)) and content:
        try:
            body = json.loads(content)
        except (ValueError, TypeError):
            return False
        error = body.get("error") if isinstance(body, dict) else None
        if not isinstance(error, dict):
            return False
        messages.append(error.get("message"))
        for key in ("errors", "details"):
            if key in error:
                if not isinstance(error[key], list):
                    return False
                entries.extend(error[key])
    return (bool(entries) and bool(messages)
            and all(isinstance(text, str) and text.strip() == _GMAIL_NOT_ENABLED_TEXT for text in messages)
            and all(isinstance(entry, dict) and entry.get("reason") == "failedPrecondition"
                    and isinstance(entry.get("message"), str) and entry["message"].strip() == _GMAIL_NOT_ENABLED_TEXT
                    for entry in entries))


def gmail_settings_status(payload: dict[str, Any]) -> tuple[str, str | None, str | None]:
    """Status, dominant error class and error of one mailbox's settings read.

    Every settings read failing, or no setting coming back at all, is ``failed``; some failing is ``partial``; none
    failing is ``ok``. A setting in a shape the collector never writes is a failed (``malformed_response``) read. A
    mailbox whose user has no Gmail service (:func:`gmail_mail_service_not_enabled`) is ``ok``: there is nothing to
    read. A ``mailService`` key in any other shape is an unreadable row, never a mailbox without Gmail.

    A row naming no readable mailbox is never ``ok``: with no readable setting it is ``failed``; when some setting
    was read it is ``partial`` (R3), because those settings are still evaluated under the row's placeholder object
    and a proven finding is never dropped (DEC-114), while the unreadable address stays a visible gap.
    """
    if gmail_mail_service_not_enabled(payload):
        return "ok", None, None
    if "mailService" in payload:
        return "failed", "malformed_response", "The Gmail settings row carries an unreadable mail service marker."
    if not gmail_mailbox_identifier(payload.get("userEmail")):
        unreadable = "The Gmail settings row names no readable mailbox."
        settings_status, _, settings_error = gmail_settings_status({**payload, "userEmail": "me"})
        if settings_status == "failed":
            return "failed", "malformed_response", unreadable
        detail = " Its settings are evaluated under a placeholder mailbox."
        return "partial", "malformed_response", unreadable + detail + (f" {settings_error}" if settings_error else "")
    # A setting, read error or ``skippedSettings`` list in a shape the collector never writes is reported as a
    # malformed read and ignored, never a crash (R3): the rest of the row is still evaluated.
    skipped, skipped_readable = gmail_skipped_settings(payload)
    attempted = [name for name in GMAIL_SETTING_NAMES if name not in skipped]
    malformed = [name for name in attempted if gmail_setting_malformed(payload, name)]
    failures = {
        name: gmail_setting_malformed_error(name) if name in malformed else payload[f"{name}_error"]
        for name in attempted
        if name in malformed or (isinstance(payload.get(f"{name}_error"), dict) and payload[f"{name}_error"])
    }
    # The settings that actually came back. A row with none (only read errors) read nothing: it is a failed read
    # with nothing counted, never a partial one whose settings were evaluated (R3). A value beside its own read error
    # was not observed either.
    read = [name for name in attempted if gmail_setting_observed(payload, name)]
    if not read and not failures:
        # A row that supplies no setting and no failed read proves nothing: it is never a complete read.
        return "failed", "malformed_response", "The Gmail settings row carries no settings."
    if not skipped_readable and not failures:
        return "partial", "malformed_response", "The Gmail skippedSettings list has a malformed shape; it was ignored."
    if not failures:
        if skipped:
            # A setting these credentials cannot read (delegates under OAuth) is a gap, never a complete read.
            names = ", ".join(sorted(skipped))
            return "partial", "subject_scope", f"Gmail settings not read with these credentials: {names}."
        return "ok", None, None
    classes = Counter(str(error.get("error_class") or "client_error") for error in failures.values())
    error_class = classes.most_common(1)[0][0]
    example = next(
        (str(error.get("error") or "") for error in failures.values() if str(error.get("error_class") or "client_error") == error_class),
        "",
    )
    status = "failed" if len(failures) == len(attempted) or not read else "partial"
    error = f"{len(failures)} of {len(attempted)} Gmail settings reads failed ({', '.join(sorted(failures))})"
    error = f"{error}: {example}" if example else error
    if not skipped_readable:
        error += " The Gmail skippedSettings list has a malformed shape; it was ignored."
    return status, error_class, error


def classify_page_error(exc: Exception) -> tuple[str, str]:
    """Class and a fixed description of a later page that failed after its retries.

    The library's text names the request URL, whose query carries the customer and the opaque page cursor, so it is
    never copied: only the HTTP status (when there is one) is kept.
    """
    error_class, message = classify_google_error(exc)
    if isinstance(exc, PolicyReadError) and exc.error_class:
        return error_class, message  # a page that could not be read: its own fixed text
    status = getattr(getattr(exc, "resp", None), "status", None) or getattr(exc, "status_code", None)
    detail = f"HTTP {status}" if isinstance(status, int) else error_class
    return error_class, f"A later page failed after its retries ({detail}); the rows read before it are kept."


class PolicyReadError(RuntimeError):
    """A Cloud Identity policies read that failed, with a fixed message.

    The library's error text names the request URL, whose query holds the customer id (and could echo a path or a
    token), so it is never copied. The HTTP status and the structured reasons are kept, so the error class and the
    token-refusal check are those of the original error.
    """

    def __init__(
        self, message: str, *, status_code: int | None = None, reasons: tuple[str, ...] = (), error_class: str | None = None
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.error_details = [{"reason": reason} for reason in reasons]
        # Set for an answer whose shape could not be read (``malformed_response``); the class then is this one.
        self.error_class = error_class


POLICY_UNREADABLE_ROWS_TEXT = "Some policies returned by the Cloud Identity policies read cannot be read; the settings they hold are unknown."


def policy_malformed_error(*, later_page: bool) -> PolicyReadError:
    """A fixed error for a policies answer that cannot be read: no policies at all, or a page of the wrong shape."""
    text = (
        "A later page of the Cloud Identity policies read could not be read; the rows read before it are kept."
        if later_page
        else "The Cloud Identity policies read returned no readable policies, so no setting could be read."
    )
    return PolicyReadError(text, error_class=POLICY_MALFORMED_ERROR_CLASS)


def policy_read_error(exc: Exception, *, surface: str = "Cloud Identity policies") -> Exception:
    """``exc`` as a :class:`PolicyReadError` with a bounded message (a fixed actionable error is kept as it is)."""
    if isinstance(exc, PolicyReadError) or (surface == "Cloud Identity policies" and isinstance(exc, GoogleWorkspaceError)):
        return exc
    error_class, message = classify_google_error(exc)
    status = getattr(getattr(exc, "resp", None), "status", None) or getattr(exc, "status_code", None)
    status = status if isinstance(status, int) and not isinstance(status, bool) else None
    # Structured reasons are API codes (``badRequest``, ``SERVICE_DISABLED``); anything else is not copied.
    # A network fault has neither a status nor a reason to be classed by again, so its class is kept.
    network = status is None and error_class == "google_transient"
    reasons = tuple(sorted(reason for reason in _error_reasons(exc) if reason in POLICY_ERROR_REASONS))
    if is_token_refusal(message):
        text = (
            f"The token exchange for the {surface} scope was refused (unauthorized_client): "
            "the domain-wide delegation does not grant that scope."
        )
    else:
        detail = f"HTTP {status}" if status is not None else error_class
        named = f"; reason {', '.join(reasons)}" if reasons else ""
        text = f"The {surface} read failed ({detail}{named})."
    return PolicyReadError(text, status_code=status, reasons=reasons, error_class=error_class if network else None)


class GoogleWorkspaceError(RuntimeError):
    def __init__(self, message: str, *, surface: str | None = None) -> None:
        super().__init__(message)
        self.surface = surface


def _error_reasons(exc: Exception) -> set[str]:
    """The structured ``reason`` values of a Google API error (``errors[]`` and ``details[]`` of its JSON body)."""
    entries: list[Any] = []
    details = getattr(exc, "error_details", None)
    if isinstance(details, list):
        entries.extend(details)
    content = getattr(exc, "content", None)
    if isinstance(content, (bytes, str)):
        try:
            body = json.loads(content)
        except (ValueError, TypeError):
            body = None
        error = body.get("error") if isinstance(body, dict) else None
        if isinstance(error, dict):
            for key in ("errors", "details"):
                if isinstance(error.get(key), list):
                    entries.extend(error[key])
    return {str(entry["reason"]) for entry in entries if isinstance(entry, dict) and entry.get("reason")}


def _refusal_class(reasons: set[str]) -> str:
    """What an HTTP 403 means. Google also sends one for a used-up quota and for an API that is not enabled in the
    Cloud project, and neither is a permission the customer has to grant."""
    if reasons & {"rateLimitExceeded", "userRateLimitExceeded", "RATE_LIMIT_EXCEEDED", "quotaExceeded", "dailyLimitExceeded"}:
        return "rate_limited"
    if reasons & {"accessNotConfigured", "SERVICE_DISABLED"}:
        return "api_not_enabled"
    return "insufficient_permissions"


def _network_fault(exc: Exception) -> bool:
    """A dropped or refused connection or a name that did not resolve, in an API call or the token exchange before it.

    A certificate that does not verify is not one: waiting does not mend it. The Google libraries are an optional
    extra, so their errors are told by class name.
    """
    if isinstance(exc, ssl.SSLCertVerificationError) or "CERTIFICATE_VERIFY_FAILED" in str(exc):
        return False
    if isinstance(exc, (TimeoutError, ConnectionError, ssl.SSLError)):
        return True
    names = {base.__name__ for base in type(exc).__mro__}
    return bool(names & {"TransportError", "ServerNotFoundError"}) or (
        "RefreshError" in names and getattr(exc, "retryable", False) is True
    )


def classify_google_error(exc: Exception) -> tuple[str, str]:
    """Class and text of a Google error. The library's text names the request URL, whose path or query holds the
    customer id: it is replaced by a marker, so no coverage row, blocker or log carries it (PRIV-CUSTOMER-ID)."""
    error_class, message = _classify_google_error(exc)
    return error_class, withhold_request_customer_ids(message, getattr(exc, "error_details", None))


def _classify_google_error(exc: Exception) -> tuple[str, str]:
    status = getattr(getattr(exc, "resp", None), "status", None) or getattr(exc, "status_code", None)
    message = str(exc)
    if isinstance(exc, PolicyReadError) and exc.error_class:
        return exc.error_class, message
    if isinstance(exc, OSError) and (exc.filename or exc.filename2):
        # A local file failure can come from the discovery library as well as from sign-in.
        filename = re.split(r"[\\/]", str(exc.filename or exc.filename2))[-1]
        message = f"{exc.strerror or type(exc).__name__}: {filename}"
    if is_token_refusal(message):
        return "insufficient_permissions", message
    if status == 403:
        return _refusal_class(_error_reasons(exc)), message
    if status == 401:
        return "unauthenticated", message
    if status == 404:
        return "resource_not_found", message
    if status == 429:
        return "rate_limited", message
    if isinstance(status, int) and status >= 500:
        return "google_transient", message
    if status is None and _network_fault(exc):
        return "google_transient", message
    return "client_error", message


# Token-exchange refusals: domain-wide delegation was not granted one of the scopes the token asked for.
_TOKEN_REFUSAL_MARKERS = ("unauthorized_client", "invalid_scope", "not authorized for any of the scopes")
# The token endpoint's ``access_denied`` error, as google-auth words a refused exchange ("access_denied: <description>",
# alone or as the first item of the RefreshError's arguments). An API answer never starts this way.
_TOKEN_ACCESS_DENIED = re.compile(r"^\(?['\"]?access_denied:")


def is_token_refusal(error: str | None) -> bool:
    """Whether an error text is a refused token exchange (a scope missing from the delegation), not an API answer."""
    text = str(error or "")
    return any(marker in text for marker in _TOKEN_REFUSAL_MARKERS) or bool(_TOKEN_ACCESS_DENIED.match(text))


_token_request = token_request


# Waits before each retry of a rate-limited (429, or a quota 403) or transient (5xx, network fault) read; then the
# error stands.
RETRY_DELAYS: tuple[float, ...] = (1.0, 2.0, 4.0)
_RETRYABLE_ERROR_CLASSES = frozenset({"rate_limited", "google_transient"})
_sleep = time.sleep


def _retryable(exc: Exception) -> bool:
    if "dailyLimitExceeded" in _error_reasons(exc):
        return False  # a daily quota: waiting seconds cannot clear it
    return classify_google_error(exc)[0] in _RETRYABLE_ERROR_CLASSES


def _execute(call: Callable[[], Any]) -> Any:
    """Run one API call, retrying rate limits, 5xx answers and network faults with backoff; other errors are raised at once."""
    for delay in (*RETRY_DELAYS, None):
        try:
            response = call()
            learn_response_customer_ids(response)
            return response
        except Exception as exc:
            if delay is None or not _retryable(exc):
                raise
            _sleep(delay)
    raise AssertionError("unreachable")  # pragma: no cover


class CollectedRows(list):
    """Rows of one Google list, plus whether the list continued past the operator's limit.

    A plain ``list`` is what a caller that does not know about limits returns; the collectors
    read ``truncated`` with ``getattr`` so both work. ``page_error`` is the error of a later page that
    could not be read even after retries: the rows before it are kept and the list is cut short.
    """

    truncated: bool = False
    result_limit: int | None = None
    page_error: Exception | None = None
    # Drive only: files whose permissions files.list left out and that were read one by one (see list_drive_files).
    # Why the list was cut when that was not the operator's limit (for example a collector's own safety cap).
    truncation_reason: str | None = None
    permission_reads: int = 0
    permission_errors: list[dict[str, Any]] | None = None
    # Drive only: files owned wholly outside the tenant, whose permissions were not read (see drive_scope).
    permission_out_of_scope: int = 0

    def __init__(
        self,
        rows: Any = (),
        *,
        truncated: bool = False,
        result_limit: int | None = None,
        page_error: Exception | None = None,
    ) -> None:
        super().__init__(rows)
        self.truncated = truncated
        self.result_limit = result_limit
        self.page_error = page_error


def _policy_page(
    payload: Any, *, row_field: str = "policies", allow_empty: bool = False,
) -> tuple[list[dict[str, Any]], str | None] | None:
    """One ``policies.list`` page as (policies, next cursor), or ``None`` when its shape cannot be read.

    Only ``policies`` holds rows (an ``items`` or ``value`` list is not a policies answer), as a list of objects. A
    page may hold no rows and still carry a cursor (Google may return an empty page before the end of a list; proto3
    JSON then leaves ``policies`` out, so ``{"nextPageToken": ...}`` alone is such a page): the read goes on. An empty
    page with no cursor proves nothing and is not read as the end of a complete list. A cursor must be a non-blank
    string of bounded length; ``""`` is proto3's unset cursor (the last page), an explicit null is not a cursor.
    """
    if not isinstance(payload, dict):
        return None
    if allow_empty:
        envelope = {row_field, "nextPageToken"}
        if row_field == "items":
            envelope.update(("kind", "etag"))
            if payload.get("kind", "admin#reports#activities") != "admin#reports#activities":
                return None
        if not payload.keys() <= envelope:
            return None
    token: str | None = None
    if "nextPageToken" in payload:
        raw = payload["nextPageToken"]
        if raw != "":
            if not isinstance(raw, str) or not raw.strip() or len(raw) > POLICY_CURSOR_MAX:
                return None
            token = raw
    if row_field not in payload:
        if allow_empty:
            return [], token
        return ([], token) if token is not None and set(payload) == {"nextPageToken"} else None
    values = payload[row_field]
    if not isinstance(values, list) or not all(isinstance(item, dict) for item in values):
        return None
    if not values and token is None and not allow_empty:
        return None
    return values, token


def _collect_policy_pages(
    request_factory: Callable[[str | None], Any], *, cap: int, bounded: bool,
    row_field: str = "policies", surface: str | None = None,
) -> CollectedRows:
    """Page through ``policies.list`` with the shape checked on every page and every bound marked.

    ``bounded`` is a probe's own limit (a cut there is the operator-style limit); otherwise ``cap`` is the safety cap
    and a cut there is ``pagination_not_followed``. A first page that fails or cannot be read raises (a malformed one
    as ``malformed_response``): nothing was read. An empty page with a new cursor is followed within the bounds. A
    later page that fails or cannot be read keeps the rows read before it as a list cut by a page error. A repeated cursor or ``POLICY_PAGE_BUDGET`` requests stop the read as not
    followed.
    """
    rows: list[dict[str, Any]] = []
    token: str | None = None
    seen_tokens: set[str] = set()
    for request in range(POLICY_PAGE_BUDGET):
        try:
            payload = _execute(lambda token=token: request_factory(token).execute())
        except Exception as exc:
            if request == 0:
                raise
            # A later page failed after its retries: keep what was read, recorded as a list cut short.
            return CollectedRows(rows, truncated=True, result_limit=cap if bounded else None, page_error=exc)
        page = _policy_page(payload, row_field=row_field, allow_empty=surface is not None)
        if page is None:
            error = (
                policy_malformed_error(later_page=request > 0) if surface is None else
                PolicyReadError(f"The {surface} read returned an unreadable page.", error_class=POLICY_MALFORMED_ERROR_CLASS)
            )
            if request == 0:
                raise error
            return CollectedRows(rows, truncated=True, result_limit=cap if bounded else None, page_error=error)
        values, token = page
        rows.extend(values)
        if len(rows) > cap or (len(rows) == cap and (bounded or surface is None)):
            cut = len(rows) > cap or bool(token)
            result = CollectedRows(rows[:cap], truncated=cut, result_limit=cap if (bounded or cut) else None)
            if cut and not bounded:
                result.truncation_reason = REASON_PAGINATION_NOT_FOLLOWED
            return result
        if not token:
            return CollectedRows(rows, result_limit=None)
        if token in seen_tokens:
            break
        seen_tokens.add(token)
    # The page budget ran out or a cursor came back a second time: the read never ended.
    result = CollectedRows(rows, truncated=True, result_limit=None)
    result.truncation_reason = REASON_PAGINATION_NOT_FOLLOWED
    return result


UNREADABLE_ROWS_TEXT = (
    "Some rows of this Google list cannot be read (not an object, or a list that is not a list); the rows read are "
    "kept, but the list is not complete."
)


def unreadable_rows_error() -> PolicyReadError:
    """A fixed error for a list answer holding a row that cannot be read: the list is not proof of absence."""
    return PolicyReadError(UNREADABLE_ROWS_TEXT, error_class=POLICY_MALFORMED_ERROR_CLASS)


UNREADABLE_CURSOR_TEXT = (
    "This Google list answer carried a continuation cursor that cannot be read (not a non-empty string); the rows "
    "read are kept, but the list is not complete."
)


def unreadable_cursor_error() -> PolicyReadError:
    """A fixed error for a page whose ``nextPageToken`` is present but not a cursor: the list may go on."""
    return PolicyReadError(UNREADABLE_CURSOR_TEXT, error_class=POLICY_MALFORMED_ERROR_CLASS)


REPEATED_CURSOR_TEXT = (
    "This Google list answer gave a continuation cursor for the second time, so the list never ends; the rows read are "
    "kept, but the list is not complete."
)


def repeated_cursor_error() -> PolicyReadError:
    """A fixed error for a cursor that was already followed: asking again would only return the same pages."""
    return PolicyReadError(REPEATED_CURSOR_TEXT, error_class=POLICY_MALFORMED_ERROR_CLASS)


def _page_cursor(payload: dict[str, Any]) -> tuple[str | None, bool]:
    """The page's continuation cursor and whether it could be read.

    Only an absent or null ``nextPageToken`` ends a list (the discovery-based Google APIs leave it out on the last
    page). Anything else that is not a non-blank string (``""``, ``0``, ``false``, a list, an object) is a cursor that
    cannot be read: the list may go on, so it proves no absence (LIVE-FIX-6 B1b).
    """
    raw = payload.get("nextPageToken")
    if raw is None:
        return None, True
    if isinstance(raw, str) and raw.strip():
        return raw, True
    return None, False


def _readable_rows(values: Any) -> tuple[list[dict[str, Any]], bool]:
    """The object rows of one list answer, and whether every row could be read (an absent or empty list can)."""
    if values is None or values == []:
        return [], True
    if not isinstance(values, list):
        return [], False
    rows = [item for item in values if isinstance(item, dict)]
    return rows, len(rows) == len(values)


def _cut(values: Any, limit: int | None) -> CollectedRows:
    """Dict rows of a single-call list cut to ``limit``; ``truncated`` says rows were dropped.

    A row that is not an object, or a list field that is not a list, is never dropped silently: the result carries a
    ``page_error`` (``malformed_response``), so the read is recorded as partial and proves no absence.
    """
    rows, whole = _readable_rows(values)
    if not limit or len(rows) <= limit:
        result = CollectedRows(rows, result_limit=limit or None)
    else:
        result = CollectedRows(rows[:limit], truncated=True, result_limit=limit)
    if not whole:
        result.page_error = unreadable_rows_error()
    return result


UNFOLLOWED_CURSOR_TEXT = (
    "This Google list is read in one call, but its answer carried a continuation cursor; the rows read are kept, but "
    "the list is not complete."
)


def _single_call_rows(payload: Any, field: str, limit: int | None) -> CollectedRows:
    """The rows of a Directory list Google answers in one call, with no paging (LIVE-FIX-6 B1c).

    orgunits.list (``organizationUnits``) and tokens.list (``items``) are
    discovery-based Directory API lists, whose JSON leaves a repeated field out when it is empty, so only an absent
    field is an empty list. A field that is present but not a list (null, false, 0, "", an object) holds rows that
    cannot be read, as does a row that is not an object, and any cursor means rows that were not read: each keeps the
    rows read and records a ``malformed_response`` page error, so the read is partial and proves no absence. A
    payload that is not an object fails the read.
    """
    if not isinstance(payload, dict):
        raise unreadable_rows_error()
    if field not in payload:
        result = CollectedRows([], result_limit=limit or None)
    elif not isinstance(payload[field], list):
        result = CollectedRows([], result_limit=limit or None, page_error=unreadable_rows_error())
    else:
        result = _cut(payload[field], limit)
    if result.page_error is None:
        token, readable = _page_cursor(payload)
        if not readable:
            result.page_error = unreadable_cursor_error()
        elif token is not None:
            result.page_error = PolicyReadError(UNFOLLOWED_CURSOR_TEXT, error_class=POLICY_MALFORMED_ERROR_CLASS)
    return result


@dataclass
class GoogleWorkspaceClient:
    """Read-only Google Workspace client.

    ``delegated`` says the credentials are a domain-wide delegation service account, so a user's own
    mailbox settings can be read by acting as that user. Directory lists always use the customer
    (``my_customer`` unless a customer id is given): ``--domain`` is a label, never a filter.
    """

    credentials: Any
    customer_id: str | None = None
    # ``--page-size``. Without it each list asks for the largest page its API takes.
    page_size: int | None = None
    delegated: bool = False
    # Whether the Drive collector may read the Directory domains list (drive_scope.read_tenant_domains): under
    # domain-wide delegation, or under OAuth only when the grant holds a scope another selected collector requires.
    tenant_domain_read: bool = False
    _services: dict[tuple[str, ...], Any] | None = None
    _subject_services: OrderedDict[tuple[str, str, str], Any] | None = None

    def __post_init__(self) -> None:
        if self._services is None:
            self._services = {}
        if self._subject_services is None:
            self._subject_services = OrderedDict()

    @property
    def customer(self) -> str:
        return self.customer_id or "my_customer"

    @property
    def per_user_delegation(self) -> bool:
        """Whether per-user settings can be read as each user (domain-wide delegation)."""
        return bool(self.delegated) and hasattr(self.credentials, "with_subject")

    def _page_size(self, top: int | None, maximum: int) -> int:
        """Rows to ask for in one page: ``--page-size`` or else the API's maximum, but never more than ``top`` or than
        the API takes in one page."""
        return max(1, min(self.page_size or maximum, top or maximum, maximum))

    def _service(self, api: str, version: str, *, scopes: tuple[str, ...] | None = None) -> Any:
        # Cloud Identity has two independently delegated reads, and one Drive read has a scope of its own. Keep their
        # discovery clients on separate tokens, including when both methods are called directly on the same
        # GoogleWorkspaceClient.
        own_token = scopes in ((INBOUND_SSO_SCOPE,), (SHARED_DRIVES_SCOPE,))
        key = (api, version, *scopes) if scopes and own_token else (api, version)
        assert self._services is not None
        if key not in self._services:
            from googleapiclient.discovery import build

            credentials = self._scoped_credentials(scopes) if scopes else self.credentials
            self._services[key] = build(api, version, credentials=credentials, cache_discovery=False)
        return self._services[key]

    def for_scopes(self, scopes: tuple[str, ...] | list[str] | None) -> GoogleWorkspaceClient:
        """A client whose calls use a token narrowed to ``scopes`` (one collector's).

        Under domain-wide delegation one scope the tenant has not authorised fails every call on the token that
        asks for it, so each collector asks only for its own: a missing scope then fails only that collector.
        Credentials that cannot be narrowed (an OAuth sign-in, which granted every scope at once) are shared as is.
        """
        wanted = tuple(scopes or ())
        if not wanted or getattr(self.credentials, "with_scopes", None) is None:
            return self
        credentials = self._scoped_credentials(wanted)
        if credentials is self.credentials:
            return self
        return replace(self, credentials=credentials, _services=None, _subject_services=None)

    def _scoped_credentials(self, scopes: tuple[str, ...]) -> Any:
        """Credentials narrowed to ``scopes``, so a scope the tenant has not authorised fails only its own calls."""
        with_scopes = getattr(self.credentials, "with_scopes", None)
        if with_scopes is None:
            return self.credentials
        try:
            return with_scopes(list(scopes))
        except Exception:  # noqa: BLE001 - fall back to the shared token rather than skip the read
            return self.credentials

    def unauthorised_scopes(self, scopes: tuple[str, ...] | list[str]) -> list[str] | None:
        """The scopes in ``scopes`` the domain-wide delegation does not grant, found by one token exchange per scope.

        A refused token says only that some scope was not authorised; asking for each scope alone names the ones
        actually missing. ``None`` when that cannot be told (credentials that cannot be narrowed, or an exchange
        that failed for another reason).
        """
        if getattr(self.credentials, "with_scopes", None) is None:
            return None
        missing: list[str] = []
        for scope in scopes:
            narrowed = self._scoped_credentials((scope,))
            if narrowed is self.credentials:
                return None
            try:
                narrowed.refresh(_token_request())
            except Exception as exc:  # noqa: BLE001
                if not is_token_refusal(str(exc)):
                    return None
                missing.append(scope)
        return missing

    def _subject_service(self, subject: str, api: str, version: str, scopes: tuple[str, ...]) -> Any:
        """A service that acts as ``subject`` with only ``scopes``; the last few are cached, never one per user."""
        cache = self._subject_services
        assert cache is not None
        key = (subject, api, version)
        if key in cache:
            cache.move_to_end(key)
            return cache[key]
        from googleapiclient.discovery import build

        credentials = user_delegated_credentials(self.credentials, subject, scopes=scopes)
        cache[key] = build(api, version, credentials=credentials, cache_discovery=False)
        while len(cache) > SUBJECT_SERVICE_CACHE_SIZE:
            cache.popitem(last=False)
        return cache[key]

    def _collect_pages(
        self,
        request_factory: Callable[[str | None], Any],
        item_key: str,
        *,
        limit: int | None,
    ) -> CollectedRows:
        limit = limit or None
        rows: list[dict[str, Any]] = []
        token: str | None = None
        followed: set[str] = set()
        first_page = True
        # A row that is not an object (null, a list, a string, a number) or a row list that is not a list is unread
        # evidence: the rows read are kept, but the list is recorded as partial, never as complete (LIVE-FIX-5 B1).
        unreadable = False

        def finish(kept: list[dict[str, Any]], *, truncated: bool = False) -> CollectedRows:
            return CollectedRows(kept, truncated=truncated, result_limit=limit,
                                 page_error=unreadable_rows_error() if unreadable else None)

        while True:
            try:
                payload = _execute(lambda token=token: request_factory(token).execute())
            except Exception as exc:
                if first_page:
                    raise
                # A later page failed after its retries: keep what was read, recorded as a list cut short.
                kept = rows[:limit] if limit is not None else rows
                return CollectedRows(kept, truncated=True, result_limit=limit, page_error=exc)
            if not isinstance(payload, dict):
                # A page that is not an object holds no rows and no cursor that can be read.
                if first_page:
                    raise unreadable_rows_error()
                kept = rows[:limit] if limit is not None else rows
                return CollectedRows(kept, truncated=True, result_limit=limit, page_error=unreadable_rows_error())
            first_page = False
            present = [payload[key] for key in (item_key, "items", "value") if key in payload]
            values = next((value for value in present if value), None)
            # A row list given as "", 0, {} or false is no list at all, not an empty one.
            page_rows, whole = _readable_rows(values)
            whole = whole and all(value is None or value == [] or value is values for value in present)
            rows.extend(page_rows)
            unreadable = unreadable or not whole
            token, cursor_readable = _page_cursor(payload)
            if not cursor_readable:
                # A cursor of the wrong type or a blank one: the list may go on, so it is cut, never complete.
                kept = rows[:limit] if limit is not None else rows
                return CollectedRows(kept, truncated=True, result_limit=limit, page_error=unreadable_cursor_error())
            if limit is not None and len(rows) >= limit:
                # More rows, or a further page, means the list was cut at the operator's limit.
                return finish(rows[:limit], truncated=len(rows) > limit or bool(token))
            if not token:
                return finish(rows)
            if token in followed:
                return CollectedRows(rows, truncated=True, result_limit=limit, page_error=repeated_cursor_error())
            followed.add(token)

    def list_directory(self, resource: str, *, top: int | None = None) -> list[dict[str, Any]]:
        service = self._service("admin", "directory_v1")
        if resource == "users":
            page_size = self._page_size(top, 500)
            # customer=my_customer lists every domain of the tenant, secondary and alias domains included.
            return self._collect_pages(
                lambda page_token: service.users().list(
                    customer=self.customer, maxResults=page_size, pageToken=page_token, orderBy="email",
                    fields=_USER_FIELDS,
                ),
                "users",
                limit=top,
            )
        if resource == "groups":
            page_size = self._page_size(top, 200)
            return self._collect_pages(
                lambda page_token: service.groups().list(
                    customer=self.customer, maxResults=page_size, pageToken=page_token, fields=_GROUP_FIELDS,
                ),
                "groups",
                limit=top,
            )
        if resource == "orgUnits":
            payload = _execute(lambda: service.orgunits().list(customerId=self.customer, type="allIncludingParent").execute())
            return _single_call_rows(payload, "organizationUnits", top)
        if resource == "domains":
            payload = _execute(lambda: service.domains().list(customer=self.customer).execute())
            domains = payload.get("domains") if isinstance(payload, dict) else None
            if not isinstance(domains, list):
                raise PolicyReadError("The Google Workspace domains list is unreadable.",
                                      error_class=POLICY_MALFORMED_ERROR_CLASS)
            rows = _cut(domains, top)
            # domains.list is read in one call: any cursor (only an absent or null one ends a list) means more rows.
            if any(not isinstance(item, dict) for item in domains) or payload.get("nextPageToken") is not None:
                rows.page_error = PolicyReadError("The Google Workspace domains list could not be read in full.",
                                                  error_class=POLICY_MALFORMED_ERROR_CLASS)
            return rows
        if resource == "roles":
            page_size = self._page_size(top, 100)
            return self._collect_pages(
                lambda page_token: service.roles().list(customer=self.customer, maxResults=page_size, pageToken=page_token),
                "items",
                limit=top,
            )
        if resource == "roleAssignments":
            page_size = self._page_size(top, 200)
            return self._collect_pages(
                lambda page_token: service.roleAssignments().list(
                    customer=self.customer,
                    maxResults=page_size,
                    pageToken=page_token,
                ),
                "items",
                limit=top,
            )
        raise GoogleWorkspaceError(f"unsupported directory resource: {resource}", surface=resource)

    def list_group_members(self, group_email: str, *, top: int | None = None) -> list[dict[str, Any]]:
        service = self._service("admin", "directory_v1")
        page_size = self._page_size(top, 200)
        return self._collect_pages(
            lambda page_token: service.members().list(
                groupKey=group_email, maxResults=page_size, pageToken=page_token, fields=_MEMBER_FIELDS,
            ),
            "members",
            limit=top,
        )

    def list_user_tokens(self, user_key: str, *, top: int | None = None) -> list[dict[str, Any]]:
        service = self._service("admin", "directory_v1")
        payload = _execute(lambda: service.tokens().list(userKey=user_key).execute())
        rows = _single_call_rows(payload, "items", top)
        # No ``fields`` mask here: it would also hide a continuation cursor. The two envelope fields of each row are
        # dropped instead, since a large domain has hundreds of thousands of grants and nothing reads them.
        rows[:] = [{key: value for key, value in row.items() if key not in {"kind", "etag"}} for row in rows]
        return rows

    def list_report_activities(
        self,
        application_name: str,
        *,
        top: int | None = None,
        start_time: str | None = None,
        end_time: str | None = None,
    ) -> list[dict[str, Any]]:
        service = self._service("admin", "reports_v1")
        page_size = self._page_size(top, 1000)

        def request(page_token: str | None) -> Any:
            kwargs = {
                "userKey": "all",
                "applicationName": application_name,
                "maxResults": page_size,
                "pageToken": page_token,
                "fields": _LOGIN_ACTIVITY_FIELDS if application_name == "login" else _ACTIVITY_FIELDS,
            }
            if start_time:
                kwargs["startTime"] = start_time
            if end_time:
                kwargs["endTime"] = end_time
            return service.activities().list(**kwargs)

        return self._collect_pages(request, "items", limit=top)

    def list_alerts(self, *, top: int | None = None) -> list[dict[str, Any]]:
        service = self._service("alertcenter", "v1beta1")
        page_size = min(self.page_size or 100, top or self.page_size or 100)
        rows = self._collect_pages(
            lambda page_token: service.alerts().list(pageSize=page_size, pageToken=page_token, fields=ALERT_FIELDS),
            "alerts",
            limit=top,
        )
        # A deleted alert is not an open incident; it never reaches the findings as one.
        kept = [alert for alert in rows if alert.get("deleted") is not True]
        if len(kept) == len(rows):
            return rows
        return CollectedRows(
            kept,
            truncated=getattr(rows, "truncated", False),
            result_limit=getattr(rows, "result_limit", None),
            page_error=getattr(rows, "page_error", None),
        )

    def get_gmail_settings_for_user(self, user_email: str) -> dict[str, Any]:
        """Settings of one mailbox, read as that user when the credentials are delegated.

        With a single admin subject the settings calls for another user's mailbox are refused, so a
        delegated client acts as each user. Without delegation only ``me`` (the signed-in user) is readable.
        """
        if self.per_user_delegation and user_email != "me":
            service = self._subject_service(user_email, "gmail", "v1", GMAIL_SETTINGS_SCOPES)
        else:
            service = self._service("gmail", "v1")
        settings = service.users().settings()
        payload: dict[str, Any] = {"userEmail": user_email}
        # Request-level masks omit owner-written settings text except the filter query used for in-memory matching.

        def _capture(name: str, getter: Callable[[], Any], *, list_key: str | None = None, default: Any = None) -> None:
            try:
                value = _execute(getter)
                if list_key is not None and isinstance(value, dict):
                    payload[name] = value.get(list_key, default if default is not None else [])
                else:
                    payload[name] = value
            except Exception as exc:  # noqa: BLE001
                error_class, error = classify_google_error(exc)
                payload[f"{name}_error"] = {"error_class": error_class, "error": error}

        try:
            payload["autoForwarding"] = _execute(lambda: settings.getAutoForwarding(userId=user_email).execute())
        except Exception as exc:  # noqa: BLE001
            if _gmail_not_enabled_error(exc):
                # No Gmail service for this user: no mailbox to read, so no further settings call is made.
                return {"userEmail": user_email, "mailService": GMAIL_SERVICE_NOT_ENABLED}
            error_class, error = classify_google_error(exc)
            payload["autoForwarding_error"] = {"error_class": error_class, "error": error}
        _capture("filters", lambda: settings.filters().list(userId=user_email, fields=GMAIL_FILTERS_FIELDS).execute(), list_key="filter", default=[])
        _capture(
            "forwardingAddresses",
            lambda: settings.forwardingAddresses().list(userId=user_email).execute(),
            list_key="forwardingAddresses",
            default=[],
        )
        _capture("sendAs", lambda: settings.sendAs().list(userId=user_email, fields=GMAIL_SEND_AS_FIELDS).execute(), list_key="sendAs", default=[])
        _capture("imap", lambda: settings.getImap(userId=user_email).execute(), default={})
        _capture("pop", lambda: settings.getPop(userId=user_email).execute(), default={})
        _capture("vacation", lambda: settings.getVacation(userId=user_email, fields=GMAIL_VACATION_FIELDS).execute(), default={})
        if self.per_user_delegation:
            _capture("delegates", lambda: settings.delegates().list(userId=user_email).execute(), list_key="delegates", default=[])
        else:
            # delegates.list answers only a service account with domain-wide delegation; an OAuth sign-in is always
            # refused, which is not a missing scope. It is recorded as not read, never as a failed read.
            payload["skippedSettings"] = ["delegates"]
            payload["delegates_error"] = {
                "error_class": "subject_scope",
                "error": "Gmail delegates can be listed only under domain-wide delegation; they were not read.",
            }
        return minimise_gmail_settings(payload)

    def list_drive_files(
        self, *, top: int | None = None, tenant_domains: Callable[[], frozenset[str] | None] | None = None,
    ) -> list[dict[str, Any]]:
        """Drive files with their sharing.

        files.list does not return ``permissions`` for items in shared drives, nor for files the subject cannot
        share. Each file it left them out of has them read with permissions.list, so its sharing is never read as
        none; a file whose permissions cannot be read either is listed in ``permission_errors``.

        ``tenant_domains`` (read once, only when needed) gives the tenant's complete domain names. A My Drive file
        all of whose owners are positively outside them is not the organisation's exposure: its permissions are not
        read and it is only counted in ``permission_out_of_scope``.
        """
        service = self._service("drive", "v3")
        page_size = self._page_size(top, 1000)
        fields = (
            "nextPageToken,files("
            "id,name,mimeType,owners(emailAddress,displayName),webViewLink,shared,driveId,permissionIds,"
            f"permissions({_DRIVE_PERMISSION_FIELDS}),modifiedTime)"
        )
        files = self._collect_pages(
            lambda page_token: service.files().list(
                pageSize=page_size,
                pageToken=page_token,
                q="trashed=false",
                includeItemsFromAllDrives=True,
                supportsAllDrives=True,
                fields=fields,
            ),
            "files",
            limit=top,
        )
        if not isinstance(files, CollectedRows):
            files = CollectedRows(files)
        errors: list[dict[str, Any]] = []
        domains: frozenset[str] | None = None
        domains_read = False
        for drive_file in files:
            file_id = str(drive_file.get("id") or "")
            if "permissions" in drive_file or not file_id:
                continue
            if tenant_domains is not None and owner_domains(drive_file):
                if not domains_read:
                    domains, domains_read = tenant_domains(), True
                if owned_outside(drive_file, domains):
                    files.permission_out_of_scope += 1
                    continue
            try:
                permissions = self._collect_pages(
                    lambda page_token, file_id=file_id: service.permissions().list(
                        fileId=file_id,
                        pageSize=100,
                        pageToken=page_token,
                        supportsAllDrives=True,
                        fields=f"nextPageToken,permissions({_DRIVE_PERMISSION_FIELDS})",
                    ),
                    "permissions",
                    limit=None,
                )
                drive_file["permissions"] = permissions
                if permissions.page_error is not None:
                    # Only some pages were read: what is there is kept, but the file's sharing is not complete.
                    raise permissions.page_error
                files.permission_reads += 1
            except Exception as exc:  # noqa: BLE001 - recorded as a coverage gap, never as no sharing
                error_class, error = classify_google_error(exc)
                errors.append({"fileId": file_id, "error_class": error_class, "error": error})
        files.permission_errors = errors
        return files

    def list_shared_drives(self, *, top: int | None = None) -> list[dict[str, Any]]:
        # drives.list takes no metadata scope, and the one it needs can also read file contents: it is asked for on a
        # token of its own, so that the file and permission reads never carry it.
        service = self._service("drive", "v3", scopes=(SHARED_DRIVES_SCOPE,))
        page_size = self._page_size(top, 100)
        return self._collect_pages(
            lambda page_token: service.drives().list(
                pageSize=page_size,
                pageToken=page_token,
                fields="nextPageToken,drives(id,name,hidden,createdTime,restrictions)",
            ),
            "drives",
            limit=top,
        )

    def get_group_settings(self, group_email: str) -> dict[str, Any]:
        service = self._service("groupssettings", "v1")
        return _execute(lambda: service.groups().get(groupUniqueId=group_email, fields=GROUP_SETTING_FIELDS).execute())

    def list_calendar_resources(self, *, top: int | None = None) -> list[dict[str, Any]]:
        service = self._service("admin", "directory_v1")
        page_size = self._page_size(top, 500)
        return self._collect_pages(
            lambda page_token: service.resources().calendars().list(
                customer=self.customer,
                maxResults=page_size,
                pageToken=page_token,
                fields=_CALENDAR_RESOURCE_FIELDS,
            ),
            "items",
            limit=top,
        )

    def list_calendar_list(self, *, top: int | None = None) -> list[dict[str, Any]]:
        service = self._service("calendar", "v3")
        page_size = self._page_size(top, 250)
        return self._collect_pages(
            lambda page_token: service.calendarList().list(
                maxResults=page_size, pageToken=page_token, fields=_CALENDAR_LIST_FIELDS,
            ),
            "items",
            limit=top,
        )

    def list_calendar_acl(self, calendar_id: str, *, top: int | None = None) -> list[dict[str, Any]]:
        service = self._service("calendar", "v3")
        page_size = self._page_size(top, 250)
        return self._collect_pages(
            lambda page_token: service.acl().list(calendarId=calendar_id, maxResults=page_size, pageToken=page_token),
            "items",
            limit=top,
        )

    def list_admin_setting_events(
        self, event_name: str, *, limit: int | None = None, start_time: str | None = None, end_time: str | None = None,
    ) -> CollectedRows:
        """Read one pinned Admin Reports event stream over its full retention, or sample it for probe.

        ``start_time`` and ``end_time`` (RFC 3339) are sent as the Reports ``startTime`` and ``endTime`` when given,
        so a caller can read several streams over one explicit interval.
        """
        if event_name not in SCUBA_ADMIN_EVENTS and event_name not in BREACH_ADMIN_EVENTS:
            raise ValueError("Unsupported admin event.")
        return self._list_pinned_report_events("admin", event_name, limit=limit, start_time=start_time, end_time=end_time)

    def list_token_authorize_events(
        self, *, limit: int | None = None, start_time: str | None = None, end_time: str | None = None,
    ) -> CollectedRows:
        application, event_name, _ = token_authorize_vocabulary()
        return self._list_pinned_report_events(
            application, event_name, limit=limit, start_time=start_time, end_time=end_time,
        )

    def _list_pinned_report_events(
        self, application: str, event_name: str, *, limit: int | None, start_time: str | None, end_time: str | None,
    ) -> CollectedRows:
        token = application == "token"
        surface = "Admin Reports token authorisations" if token else "Admin Reports setting events"
        # actor.profileId is the Directory user identifier. No email, IP or customer id is needed.
        # https://developers.google.com/workspace/admin/reports/reference/rest/v1/activities/list
        actor = ",actor(profileId)" if token else ""
        parameters = "parameters(name,value,multiValue)" if token else "parameters"
        cap = SCUBA_EVENT_LIMIT if limit is None else min(limit, SCUBA_EVENT_LIMIT)
        bounds = {key: value for key, value in (("startTime", start_time), ("endTime", end_time)) if value}
        try:
            service = self._service("admin", "reports_v1")
            rows = _collect_policy_pages(
                lambda cursor: service.activities().list(
                    userKey="all", applicationName=application, eventName=event_name, pageToken=cursor,
                    maxResults=self._page_size(cap, 1000),
                    fields=f"kind,nextPageToken,items(id(time),events(name,{parameters}){actor})",
                    **bounds,
                ),
                cap=cap, bounded=limit is not None, row_field="items", surface=surface,
            )
        except Exception as exc:
            raise policy_read_error(exc, surface=surface) from None
        if rows.page_error is not None:
            rows.page_error = policy_read_error(rows.page_error, surface=surface)
        return rows

    def list_inbound_sso_assignments(self, *, limit: int | None = None) -> CollectedRows:
        """Read Cloud Identity assignments on the inbound-SSO scope, or sample them for probe."""
        surface = "Cloud Identity inbound SSO assignments"
        if not POLICY_UNIT_ID.fullmatch(self.customer):
            raise PolicyReadError("The Cloud Identity customer identifier is invalid.", error_class=POLICY_MALFORMED_ERROR_CLASS)
        try:
            service = self._service("cloudidentity", "v1", scopes=(INBOUND_SSO_SCOPE,))
            rows = _collect_policy_pages(
                lambda token: service.inboundSsoAssignments().list(
                    filter=f'customer=="customers/{self.customer}"', pageToken=token,
                    pageSize=self._page_size(limit, 100),
                    fields="nextPageToken,inboundSsoAssignments(targetOrgUnit,targetGroup,ssoMode)",
                ),
                cap=limit or POLICY_PAGE_BUDGET * 100, bounded=limit is not None,
                row_field="inboundSsoAssignments", surface=surface,
            )
        except Exception as exc:
            raise policy_read_error(exc, surface=surface) from None
        if rows.page_error is not None:
            rows.page_error = policy_read_error(rows.page_error, surface=surface)
        return rows

    def list_policies(self, *, limit: int | None = None) -> list[dict[str, Any]]:
        """Cloud Identity policies for the SCuBA setting types (read-only policies scope).

        One paged read of every allow-listed setting type (``_POLICY_SETTINGS_FILTER``). The operator's ``--top`` never
        bounds it; only the preflight probe passes a ``limit``. Otherwise ``POLICY_SETTINGS_ROW_CAP``,
        ``POLICY_PAGE_BUDGET`` and cursor repeat detection stop a runaway read. A read cut by any of them, by a later
        page error or by a later page whose shape cannot be read comes back marked, so the collector and the probe
        record it as incomplete. A first page that cannot be read, or no policies at all, raises ``malformed_response``. A
        probe that got no policy because a later page failed raises the error of that page.
        Any error raised carries a fixed message (see :func:`policy_read_error`).
        """
        try:
            service = self._service("cloudidentity", "v1", scopes=(POLICIES_SCOPE,))
            policies = getattr(service, "policies", None)
            if policies is None:
                raise GoogleWorkspaceError(
                    "the installed google-api-python-client has no cloudidentity v1 policies resource; upgrade it",
                    surface="policies",
                )
            cap = limit or POLICY_SETTINGS_ROW_CAP
            page_size = self._page_size(cap, 100)
            policy_filter = f'customer == "customers/{self.customer}" && {_POLICY_SETTINGS_FILTER}'
            rows = _collect_policy_pages(
                lambda page_token: policies().list(pageSize=page_size, pageToken=page_token, filter=policy_filter),
                cap=cap,
                bounded=limit is not None,
            )
            if limit is not None:
                # The probe has no collector behind it to check the rows: a read whose rows cannot be read did not
                # read a setting, and one where only some can be read is not a complete read.
                from .collectors import policy_row_readable

                readable = [row for row in rows if policy_row_readable(row)]
                if not readable:
                    if rows.page_error is not None and not isinstance(rows.page_error, PolicyReadError):
                        raise rows.page_error  # a later page was refused or failed, which is why nothing was read
                    raise policy_malformed_error(later_page=False)
                if len(readable) < len(rows) and rows.page_error is None:
                    rows.page_error = PolicyReadError(POLICY_UNREADABLE_ROWS_TEXT, error_class=POLICY_MALFORMED_ERROR_CLASS)
                rows[:] = readable
        except Exception as exc:
            raise policy_read_error(exc) from None
        if rows.page_error is not None:
            rows.page_error = policy_read_error(rows.page_error)
        return rows

    def list_devices(self, resource: str, *, top: int | None = None) -> list[dict[str, Any]]:
        service = self._service("admin", "directory_v1")
        # FULL projection carries the posture fields (encryption, password, patch level, auto-update
        # expiration); ``fields`` keeps the response to the ones the audit reads.
        if resource == "mobile":
            page_size = self._page_size(top, 100)
            return self._collect_pages(
                lambda page_token: service.mobiledevices().list(
                    customerId=self.customer,
                    maxResults=page_size,
                    pageToken=page_token,
                    projection="FULL",
                    fields=_MOBILE_DEVICE_FIELDS,
                ),
                "mobiledevices",
                limit=top,
            )
        if resource == "chromeos":
            page_size = self._page_size(top, 300)
            return self._collect_pages(
                lambda page_token: service.chromeosdevices().list(
                    customerId=self.customer,
                    maxResults=page_size,
                    pageToken=page_token,
                    projection="FULL",
                    fields=_CHROMEOS_DEVICE_FIELDS,
                ),
                "chromeosdevices",
                limit=top,
            )
        raise GoogleWorkspaceError(f"unsupported device resource: {resource}", surface=resource)
