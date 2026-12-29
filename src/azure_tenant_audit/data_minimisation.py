"""Drop user-authored mailbox text before it reaches raw or normalized output.

Gmail vacation-responder text, Gmail send-as signatures and Microsoft Graph automatic-reply
message bodies are written by the mailbox owner and are mailbox content in all but name. The
findings read only the booleans around them, so only whether a field is set and how long it is
leave the collectors for the Graph reply bodies: each dropped field ``f`` becomes ``fLength`` (an integer)
and ``hasF`` (a boolean). Gmail vacation text, signatures and other filter text are excluded by the
request masks. Gmail filter ``criteria.query`` is requested for in-memory sender matching and discarded after classification.

The words an owner chose for an inbox rule or a Gmail filter are dropped. Graph word lists become
``fCount`` and ``hasF``. Security-sender matching runs in memory, leaving a boolean and no new addresses.
Graph sender address predicates are dropped. Forwarding targets still support forwarding classification.

These functions run on live collection, on the offline replay path (the normalizers) and in the
bundle writer, so the statement holds however a bundle was produced.

Intune configuration profiles (``/deviceManagement/deviceConfigurations``) carry the settings of their type, and some
of those are secrets: the values of a custom Windows or Android profile, a product key, a Wi-Fi key, the base64
``.mobileconfig`` bytes of a custom Apple profile (``payload``). Each profile is projected onto the fields the audit
reads (``DEVICE_CONFIGURATION_FIELDS``) before any chunk callback sees it; ``payload`` leaves ``payloadLength`` and
``hasPayload`` (``minimise_device_configurations``).

A security alert carries an evidence list with message subjects, people and process command lines, and an eDiscovery
search carries the search query. Alerts, cases, searches and case operations are projected onto the fields below as well
(``minimise_security_alerts``, ``minimise_ediscovery_cases``, ``minimise_ediscovery_searches`` and
``minimise_ediscovery_operations``).

Cloud Identity Policy API settings (``minimise_policy_settings``) are admin configuration, but some setting
values are text an admin typed (a custom user message, a rule name, a description, Gmail address lists) and a
policy's CEL query can name units and groups. A policy is projected onto the fields the audit reads: its type, its
targets and order, the parsed scope of its query (``query_scope``, never the query) and its setting's type and
value. Each setting has a field allow-list with typed fields and fixed enum membership. Administrator text and
unrecognised fields are discarded; a value that held an unrecognised field keeps a fixed marker, never its name. An
unreadable allow-listed value remains marked as unknown.
Each Gmail address list becomes its id, its entry count and its count of domain-shaped entries
(``^[^@]+\\.[^@]+$``, ScubaGoggles' own test). A list whose entries or id cannot be read keeps ``None`` counts
(unknown), never zero.

They never mutate their
input and are idempotent.
"""
from __future__ import annotations

import math
import re
import sys
from collections.abc import Callable
from typing import Any, Literal

from .application_audit import (
    application_audit_activity,
    minimise_application_audit_row,
)
from .collection_gaps import REASON_UNKNOWN, TRUNCATION_REASONS, section_was_cut
from .conditional_access_audit import is_ca_update, minimise_ca_audit_row
from .endpoint_posture import UPDATE_RING_FIELDS, project
from .google_policy_schema import (
    CUSTOMER_ID,
    POLICY_VALUE_SCHEMAS,
    TAKEOUT_SETTING_TYPES,
    UNRECOGNISED_POLICY_FIELD,
    RequiredPolicyField,
    policy_reference,
    policy_scalar,
)

VACATION_TEXT_FIELDS = ("responseSubject", "responseBodyPlainText", "responseBodyHtml")
# The signature, and the server and login name of an external mail account.
SEND_AS_TEXT_FIELDS = ("signature", "smtpMsa")
AUTO_REPLY_TEXT_FIELDS = ("internalReplyMessage", "externalReplyMessage")
# Graph messageRule predicates holding words the owner chose (arrays of strings).
RULE_CONDITION_WORD_FIELDS = (
    "subjectContains",
    "bodyContains",
    "bodyOrSubjectContains",
    "headerContains",
    "senderContains",
    "recipientContains",
)
GMAIL_FILTER_TEXT_FIELDS = ("query", "negatedQuery", "subject")
INBOX_SECURITY_SENDER_SIGNAL = "m365.inbox_rule_deletes_security_sender"
SECURITY_SENDER_SUPPRESSED = "suppresses_security_sender"
DEVICE_CONFIGURATION_PAYLOAD_FIELDS = ("payload",)
DEVICE_CONFIGURATION_SECTION_KEYS = ("deviceConfigurations", "deviceConfigurationProfiles")
DEVICE_CONFIGURATION_FIELDS = tuple(dict.fromkeys((
    "id", "displayName", "description", "@odata.type", "state", "version", "createdDateTime", "lastModifiedDateTime",
    "payloadLength", "hasPayload", *UPDATE_RING_FIELDS,
)))
# Fields that only a deviceConfiguration record carries, which mark one outside its section (a chunk row).
_DEVICE_CONFIGURATION_SECRET_FIELDS = ("omaSettings", "productKey")
SECURITY_ALERT_SECTION_KEYS = ("securityAlerts", "xdrAlerts")
SECURITY_ALERT_FIELDS = (
    "id", "title", "severity", "status", "category", "serviceSource", "detectionSource", "createdDateTime",
    "lastUpdateDateTime", "firstActivityDateTime", "lastActivityDateTime", "resolvedDateTime",
)
EDISCOVERY_CASE_FIELDS = ("id", "displayName", "status", "createdDateTime")
EDISCOVERY_SEARCH_FIELDS = ("id", "displayName", "status")
EDISCOVERY_OPERATION_FIELDS = ("id", "@odata.type", "action", "status", "createdDateTime", "completedDateTime")
# What a search or an export operation holds beyond its state, dropped wherever it appears.
_EDISCOVERY_DETAIL_FIELDS = ("contentQuery", "exportFileMetadata")


def strip_text_fields(item: dict[str, Any], fields: tuple[str, ...], *, keep_presence: bool = True) -> dict[str, Any]:
    """Copy of ``item`` with each text field removed.

    With ``keep_presence`` each is replaced by ``<field>Length`` and ``has<Field>``; without it nothing is
    left in its place (Gmail, DEC-012). A field that is already gone leaves any existing length untouched.
    """
    result = dict(item)
    for name in fields:
        if name not in result:
            continue
        value = result.pop(name)
        if not keep_presence:
            continue
        length = len(value) if isinstance(value, str) else 0
        result.setdefault(f"{name}Length", length)
        result.setdefault(f"has{name[0].upper()}{name[1:]}", length > 0)
    return result


def strip_word_lists(item: dict[str, Any], fields: tuple[str, ...]) -> dict[str, Any]:
    """Copy of ``item`` with each list of owner-chosen words replaced by ``<field>Count`` and ``has<Field>``."""
    result = dict(item)
    for name in fields:
        if name not in result:
            continue
        value = result.pop(name)
        if isinstance(value, list):
            count = sum(1 for word in value if isinstance(word, str) and word.strip())
        else:
            count = 1 if isinstance(value, str) and value.strip() else 0
        result.setdefault(f"{name}Count", count)
        result.setdefault(f"has{name[0].upper()}{name[1:]}", count > 0)
    return result


_RULE_SENDER_ADDRESS = re.compile(r"[^\s<>@,]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")


def rule_sender_address(value: Any) -> str | None:
    """Recognise only a whole address, optionally inside a display-name form."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith(">") and text.count("<") == text.count(">") == 1:
        text = text.rsplit("<", 1)[1][:-1].strip()
    return text.lower() if len(text) <= 254 and _RULE_SENDER_ADDRESS.fullmatch(text) else None


def security_sender_addresses(signal_id: str, domains: set[str] | frozenset[str]) -> frozenset[str]:
    from .breach import signal_parameters

    params = signal_parameters(signal_id)
    return frozenset(params["vendor_security_senders"]) | frozenset(
        f"{local}@{domain}" for local in params["security_sender_local_parts"] for domain in domains
    )


def _graph_sender_predicates(predicates: Any) -> tuple[set[str], list[str]] | None:
    # https://learn.microsoft.com/en-us/graph/api/resources/messagerulepredicates?view=graph-rest-1.0
    if not isinstance(predicates, dict):
        return None
    raw_addresses, words = predicates.get("fromAddresses", []), predicates.get("senderContains", [])
    if not isinstance(raw_addresses, list) or not isinstance(words, list):
        return None
    if not all(isinstance(word, str) and word.strip() for word in words):
        return None
    if not words and (predicates.get("senderContainsCount") or predicates.get("hasSenderContains")):
        return None  # an older capture retained only the counts
    addresses = set()
    for entry in raw_addresses:
        address = entry.get("emailAddress") if isinstance(entry, dict) else None
        text = rule_sender_address(address.get("address")) if isinstance(address, dict) else None
        if text is None:
            return None
        addresses.add(text)
    return addresses, [word.lower() for word in words]


def graph_security_sender_suppressed(
    actions: Any, conditions: Any, exceptions: Any, domains: set[str] | None,
    deleted_folder_ids: set[str] | None,
) -> bool | None:
    """Whether a rule suppresses a pinned security sender. An unreadable predicate or move stays unknown."""
    # https://learn.microsoft.com/en-us/graph/api/resources/messageruleactions?view=graph-rest-1.0
    if not isinstance(actions, dict):
        return None
    if any(key in actions and type(actions[key]) is not bool for key in ("delete", "permanentDelete", "markAsRead")):
        return None
    move = actions.get("moveToFolder")
    if "moveToFolder" in actions and (not isinstance(move, str) or not move.strip()):
        return None
    # https://learn.microsoft.com/en-us/graph/api/resources/mailfolder?view=graph-rest-1.0
    suppresses = bool(
        actions.get("delete") or actions.get("permanentDelete")
        or (move and (actions.get("markAsRead") or move.lower() in {"deleteditems", "deleted items"}
                      or move in (deleted_folder_ids or ())))
    )
    if not suppresses and not (move and deleted_folder_ids is None):
        return False
    senders = _graph_sender_predicates(conditions)
    excepted = _graph_sender_predicates(exceptions)
    if senders is None or excepted is None:
        return None
    exact, contains = senders
    if not exact and not contains:
        return False
    excluded, excludes_words = excepted
    candidates = security_sender_addresses(INBOX_SECURITY_SENDER_SIGNAL, domains or set())
    matched = any(
        (not exact or sender in exact)
        and (not contains or any(word in sender for word in contains))
        and not ((excluded or excludes_words) and (not excluded or sender in excluded)
                 and (not excludes_words or any(word in sender for word in excludes_words)))
        for sender in candidates
    )
    if matched:
        return True if suppresses else None
    return False if domains is not None else None


def minimise_graph_inbox_rule(item: dict[str, Any]) -> dict[str, Any]:
    """Remove sender addresses and reduce rule and exception keywords to counts."""
    result = dict(item)
    for key in ("conditions", "exceptions"):
        if isinstance(predicates := result.get(key), dict):
            result[key] = strip_word_lists(predicates, RULE_CONDITION_WORD_FIELDS)
            result[key].pop("fromAddresses", None)
        elif key in result:
            result[key] = None
    return result


def graph_rule_domains(payloads: dict[str, Any]) -> set[str] | None:
    """Verified domains available to an offline inbox-rule replay."""
    hybrid = payloads.get("domains_hybrid")
    section = hybrid.get("domains") if isinstance(hybrid, dict) else None
    if not isinstance(section, dict) or section_was_cut(section) or section.get("error") or section.get("error_class"):
        return None
    rows = section.get("value")
    if not isinstance(rows, list) or not all(
        isinstance(row, dict) and isinstance(row.get("id"), str) and row["id"] and type(row.get("isVerified")) is bool
        for row in rows
    ):
        return None
    return {row["id"].lower() for row in rows if row["isVerified"]}


def replay_graph_inbox_rule(item: dict[str, Any], domains: set[str] | None) -> dict[str, Any]:
    """Derive the same boolean from an older capture, before minimising the legacy criteria."""
    if SECURITY_SENDER_SUPPRESSED not in item:
        suppressed = graph_security_sender_suppressed(
            item.get("actions"), item.get("conditions", {}), item.get("exceptions", {}), domains, None,
        )
        item = {**item, SECURITY_SENDER_SUPPRESSED: suppressed}
    return minimise_graph_inbox_rule(item)


def prepare_graph_inbox_rule_replay(sample: dict[str, Any]) -> dict[str, Any]:
    mailbox = sample.get("mailbox_forwarding")
    section = mailbox.get("messageRules") if isinstance(mailbox, dict) else None
    if not isinstance(section, dict) or not isinstance(items := section.get("value"), list):
        return sample
    domains = graph_rule_domains(sample)
    rows = [replay_graph_inbox_rule(item, domains) if isinstance(item, dict) else item for item in items]
    return {**sample, "mailbox_forwarding": {**mailbox, "messageRules": {**section, "value": rows}}}


def _project_rows(value: Any, project_row: Callable[[dict[str, Any]], dict[str, Any]]) -> Any:
    """Copy of a list section with every row projected: a list of rows, or a section that holds one under any key.

    A section's own markers (its error, counts and chunk files) stay. A lone object with an id is a row too.
    """
    if isinstance(value, list):
        return [project_row(item) if isinstance(item, dict) else item for item in value]
    if not isinstance(value, dict):
        return value
    if "value" not in value and ("id" in value or "@odata.type" in value):
        return project_row(value)
    return {key: _project_rows(item, project_row) for key, item in value.items()}


def _minimise_device_configuration(item: dict[str, Any]) -> dict[str, Any]:
    return project(strip_text_fields(item, DEVICE_CONFIGURATION_PAYLOAD_FIELDS), DEVICE_CONFIGURATION_FIELDS)


def _is_device_configuration(item: dict[str, Any]) -> bool:
    odata_type = item.get("@odata.type")
    return any(name in item for name in _DEVICE_CONFIGURATION_SECRET_FIELDS) or ("payload" in item and (
        "payloadFileName" in item
        or "payloadName" in item
        or (isinstance(odata_type, str) and odata_type.lower().endswith("customconfiguration"))
    ))


def minimise_device_configurations(value: Any) -> Any:
    """Copy of an Intune deviceConfigurations section, or of its rows, with only the fields the audit reads."""
    return _project_rows(value, _minimise_device_configuration)


def minimise_security_alerts(value: Any) -> Any:
    """Copy of a ``/security/alerts_v2`` section, or of its rows, without the alert evidence and descriptions."""
    return _project_rows(value, lambda item: project(item, SECURITY_ALERT_FIELDS))


def minimise_ediscovery_cases(value: Any) -> Any:
    return _project_rows(value, lambda item: project(item, EDISCOVERY_CASE_FIELDS))


def minimise_ediscovery_searches(value: Any) -> Any:
    """Copy of a case's searches without the search query."""
    return _project_rows(value, lambda item: project(item, EDISCOVERY_SEARCH_FIELDS))


def minimise_ediscovery_operations(value: Any) -> Any:
    """Copy of a case's operations without the export file names and addresses."""
    return _project_rows(value, lambda item: project(item, EDISCOVERY_OPERATION_FIELDS))


_EDISCOVERY_CASE_READS: dict[str, Callable[[Any], Any]] = {
    "searches": minimise_ediscovery_searches,
    "operations": minimise_ediscovery_operations,
}


# The mailbox a Gmail settings row names: the signed-in mailbox (``me``, OAuth) or one Google account address
# (domain-wide delegation). A Google username holds letters, digits, ``.``, ``_``, ``-``, ``+`` and ``'``; a domain is
# dot-separated DNS labels (letters, digits, inner hyphens) under an alphabetic top-level label. A local part made only
# of dots names nothing.
_GMAIL_MAILBOX_ADDRESS = re.compile(
    r"(?!\.+@)[A-Za-z0-9._'+-]{1,64}@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}"
)
# What a Gmail settings row keeps in place of a ``userEmail`` that names no readable mailbox: never the value itself.
UNREADABLE_MAILBOX = "redacted:mailbox"


def gmail_mailbox_identifier(value: Any) -> bool:
    """Whether a Gmail settings row's ``userEmail`` names one mailbox: ``me`` or a single Google account address."""
    return isinstance(value, str) and len(value) <= 254 and (value == "me" or bool(_GMAIL_MAILBOX_ADDRESS.fullmatch(value)))


def minimise_gmail_settings(payload: dict[str, Any]) -> dict[str, Any]:
    """Gmail settings for one user without vacation-responder or signature text. A ``userEmail`` that names no
    readable mailbox (:func:`gmail_mailbox_identifier`) becomes ``UNREADABLE_MAILBOX``, so it never reaches raw or
    normalised output."""
    result = dict(payload)
    if "userEmail" in result and not gmail_mailbox_identifier(result["userEmail"]):
        result["userEmail"] = UNREADABLE_MAILBOX
    vacation = result.get("vacation")
    if isinstance(vacation, dict):
        result["vacation"] = strip_text_fields(vacation, VACATION_TEXT_FIELDS, keep_presence=False)
    send_as = result.get("sendAs")
    if isinstance(send_as, list):
        result["sendAs"] = [
            strip_text_fields(item, SEND_AS_TEXT_FIELDS, keep_presence=False) if isinstance(item, dict) else item for item in send_as
        ]
    return result


def _policy_vocabulary() -> tuple[tuple[str, ...], tuple[str, ...], frozenset[str], tuple[str, ...]]:
    """Google's address-list keys, policy types and system groups, and the product's query scopes. They are returned
    from a function body rather than written in module-level constants, so none becomes a product field name the
    shareable redaction keeps (``output_redaction._D5_FIELD_NAMES``, DEC-171); a person or group with that name is
    still pseudonymised where it is a mapping key."""
    return (
        ("addressList", "blockedAddressList"),
        ("ADMIN", "SYSTEM", "POLICY_TYPE_UNSPECIFIED"),
        frozenset({"WORKSPACE_ALL_ADMIN_GROUP", "UNCONSENTED_CHILD_GROUP"}),
        ("targets", "licences", "other", "unreadable"),
    )


# Policy API objects. A policy keeps only what the audit reads, in a fixed shape: its ``type``, its targets and order
# (``policyQuery.orgUnit``, ``group`` and ``sortOrder``), the scope its CEL ``query`` was parsed into
# (``policyQuery.query_scope``, never the query text) and its setting's ``type`` and projected ``value``. The tenant's
# customer id, the policy resource name and every other field are dropped.
POLICY_ADDRESS_LIST_KEYS, POLICY_TYPES, POLICY_SYSTEM_GROUPS, POLICY_QUERY_SCOPES = _policy_vocabulary()
POLICY_SETTING_TYPE = re.compile(r"settings/[a-z0-9_]+(?:\.[a-z0-9_]+)+")
# SCuBA's service prefixes and exact setting types, shared by the request and response checks.
POLICY_TYPE_PATTERN = (
    r"^settings/((gmail|security|drive_and_docs|calendar|chat|meet|classroom|groups_for_business|sites|takeout|"
    r"data_regions|workspace_marketplace|api_controls|provisioning|multi_party_approval|"
    r"enterprise_service_restrictions|early_access_apps|gemini_app|access_approval|access_management)\..*|"
    rf"{'|'.join(map(re.escape, TAKEOUT_SETTING_TYPES))}|rule\.system_defined_alerts)$"
)
POLICY_TYPE_ALLOWED = re.compile(POLICY_TYPE_PATTERN)
TWO_STEP_SETTING_PREFIX = "settings/security.two_step_verification_"
UNRECOGNISED_POLICY_SETTING = "unrecognised"
# An enum field whose text is outside the pinned vocabulary keeps this marker in place of the text.
UNRECOGNISED_POLICY_VALUE = "unrecognised"
POLICY_UNIT_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}")
POLICY_QUERY_MAX = 4_096
_DOMAIN_ENTRY = re.compile(r"^[^@]+\.[^@]+$")
# The names of Google's system-defined alert rules read by ScubaGoggles v1.1.0 (parsers/system_rules_parser.py).
UNRECOGNISED_SYSTEM_ALERT_NAME = "unrecognised"
POLICY_SYSTEM_ALERT_NAMES = frozenset(
    {
        "Account suspension warning",
        "Calendar settings changed",
        "Device compromised",
        "Domain data export initiated",
        "Drive settings changed",
        "Email settings changed",
        "Gmail potential employee spoofing",
        "Google Operations",
        "Government-backed attacks",
        "Leaked password",
        "Malware message detected post-delivery",
        "Mobile settings changed",
        "Phishing in inboxes due to bad whitelist",
        "Phishing message detected post-delivery",
        "Rate limited recipient",
        "SSO profile added",
        "SSO profile updated",
        "Spike in user-reported spam",
        "Super admin password reset",
        "Suspicious device activity",
        "Suspicious login",
        "Suspicious message reported",
        "Suspicious programmatic login",
        "User granted Admin privilege",
        "User suspended (Google identity alert)",
        "User suspended due to suspicious activity",
        "User suspended for spamming",
        "User suspended for spamming through relay",
        "User's Admin privilege revoked",
        "User-reported phishing",
    }
)


def finite_policy_number(value: Any) -> bool:
    """Check an API double without converting a potentially out-of-range integer."""
    if type(value) is int:
        return -sys.float_info.max <= value <= sys.float_info.max
    return isinstance(value, float) and math.isfinite(value)


def policy_unit_id(value: Any) -> bool:
    return isinstance(value, str) and bool(POLICY_UNIT_ID.fullmatch(value)) and CUSTOMER_ID.search(value) is None


def _address_counts(container: Any) -> tuple[int, int] | None:
    """The total and domain entry counts, or ``None`` for an unreadable list."""
    if not isinstance(container, dict) or any(key != "address" for key in container):
        # An unknown key may be the entries under a new name: unreadable, not empty. ``{}`` is an empty list
        # (proto3 JSON omits an empty repeated field).
        return None
    entries = container.get("address", [])
    if not isinstance(entries, list):
        return None
    domains = 0
    for entry in entries:
        text = entry.get("address") if isinstance(entry, dict) else entry
        if not isinstance(text, str) or not (clean := text.strip()):
            # A blank entry is unreadable, not an entry that is or is not a domain.
            return None
        if _DOMAIN_ENTRY.fullmatch(clean):
            domains += 1
    return len(entries), domains


def _address_list_summary(entry: Any) -> dict[str, Any]:
    """Keep a usable list ID and counts, or unknown counts when any entries cannot be read."""
    unknown = {"id": None, "entry_count": None, "domain_entry_count": None}
    if not isinstance(entry, dict) or not policy_reference(entry.get("id")):
        return unknown
    unknown["id"] = entry["id"]
    containers = [entry[key] for key in POLICY_ADDRESS_LIST_KEYS if key in entry]
    if not containers:
        # A previously minimised list needs both consistent counts.
        total, domains = entry.get("entry_count"), entry.get("domain_entry_count")
        if type(total) is int and type(domains) is int and 0 <= domains <= total:
            return {"id": entry["id"], "entry_count": total, "domain_entry_count": domains}
        return unknown
    total, domains = 0, 0
    for container in containers:
        counts = _address_counts(container)
        if counts is None:
            return unknown
        count, domain_count = counts
        total += count
        domains += domain_count
    return {
        "id": entry["id"],
        "entry_count": total,
        "domain_entry_count": domains,
    }


_CAMEL_BOUNDARY = re.compile(r"(?<!^)(?=[A-Z])")


def _snake_policy_field(key: str) -> str:
    return _CAMEL_BOUNDARY.sub("_", key).lower()


def _project_policy_object(value: dict[str, Any], schema: dict[str, Any]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, field in schema.items():
        alias = _snake_policy_field(key)
        # The legacy 2SV aliases have their own checked keys in the schema.
        if alias in schema:
            alias = key
        if key in value or alias in value:
            projected = _project_policy_field(value.get(key, value.get(alias)), field)
            if key != alias and key in value and alias in value and projected != _project_policy_field(value[alias], field):
                projected = None
            result[key] = projected
        elif isinstance(field, RequiredPolicyField) and (
            field.when is None or value.get(field.when, value.get(_snake_policy_field(field.when))) is True
        ):
            result[key] = None
    return result


def _project_policy_field(value: Any, schema: Any) -> Any:
    if isinstance(schema, RequiredPolicyField):
        return _project_policy_field(value, schema.schema)
    if isinstance(schema, dict):
        return _project_policy_object(value, schema) if isinstance(value, dict) else None
    if isinstance(schema, list):
        return [_project_policy_field(item, schema[0]) for item in value] if isinstance(value, list) else None
    if schema == "address-lists":
        return [_address_list_summary(item) for item in value] if isinstance(value, list) else None
    if schema == "system-alert-name":
        if not isinstance(value, str):
            return None
        return value if value in POLICY_SYSTEM_ALERT_NAMES else UNRECOGNISED_SYSTEM_ALERT_NAME
    if isinstance(schema, tuple) and isinstance(value, str) and value not in schema:
        # An enum member Google added after the pin is still a value that was read: this field alone becomes the
        # fixed marker (as the setting events do), never a null that leaves the whole policy row unreadable and the
        # rest of its section unknown. The rules read the marker as an unknown value.
        return UNRECOGNISED_POLICY_VALUE
    return policy_scalar(value, schema)


def policy_value_schema(setting_type: Any) -> dict[str, Any] | None:
    if isinstance(setting_type, str) and setting_type.startswith("settings/"):
        return POLICY_VALUE_SCHEMAS.get(setting_type.removeprefix("settings/"))
    return None


def policy_is_unrecognised(policy: Any) -> bool:
    """An unsupported setting of a requested type, or its fixed marker in saved evidence."""
    setting = policy.get("setting") if isinstance(policy, dict) else None
    setting_type = setting.get("type") if isinstance(setting, dict) else None
    return isinstance(setting_type, str) and (
        setting_type == UNRECOGNISED_POLICY_SETTING
        or (
            not setting_type.startswith(TWO_STEP_SETTING_PREFIX)
            and POLICY_SETTING_TYPE.fullmatch(setting_type) is not None
            and POLICY_TYPE_ALLOWED.fullmatch(setting_type) is not None
            and policy_value_schema(setting_type) is None
        )
    )


def minimise_policy_value(setting_type: Any, value: Any) -> Any:
    """Project only named fields of the setting's schema; nulls preserve read failures on replay."""
    schema = policy_value_schema(setting_type)
    if schema is not None and setting_type == "settings/rule.system_defined_alerts" and isinstance(value, dict) and "rules" in value:
        # Older widened samples can carry the alert entries in a single list.
        schema = {"rules": schema["rules"]}
    if schema is None:
        return None
    projected = _project_policy_field(value, schema)
    # A field outside the schema may be a schema field under a new name, so the value keeps a fixed marker for it. A
    # setting without schema fields and the system alerts hold administrator text that is dropped by design; an alert
    # without its name or state is unreadable already.
    if (
        schema
        and setting_type != "settings/rule.system_defined_alerts"
        and isinstance(projected, dict)
        and not {*schema, *map(_snake_policy_field, schema)}.issuperset(value)
    ):
        projected[UNRECOGNISED_POLICY_FIELD] = True
    return projected


# What a Google policies section may carry besides its rows: the outcome markers of the read, with fixed values only.
POLICY_ERROR_CLASSES = (
    "client_error",
    "insufficient_permissions",
    "unauthenticated",
    "resource_not_found",
    "rate_limited",
    "google_transient",
    "api_not_enabled",
    "malformed_response",
)


def minimise_policy_section(name: str, section: dict[str, Any]) -> dict[str, Any]:
    """One Google policies section (``policySettings`` or ``twoStepVerificationPolicies``) with fixed markers only.

    The rows are minimised. An error marker keeps its class when it is a known one (else ``client_error``) and gets a
    fixed text, so a sample or an earlier writer cannot carry a customer id, a path or other free text through it. A
    cut marker keeps a known reason (else ``unknown``) and whole counts. Any other key is dropped.
    """
    result: dict[str, Any] = {}
    if "value" in section:
        result["value"] = minimise_policy_settings(section["value"])
    if section.get("error") or section.get("error_class"):
        error_class = section.get("error_class")
        error_class = error_class if error_class in POLICY_ERROR_CLASSES else "client_error"
        result["error_class"] = error_class
        result["error"] = f"{name}: the Cloud Identity policies read failed ({error_class})."
    if section_was_cut(section):
        result["collection_truncated"] = True
        reason = section.get("truncation_reason")
        result["truncation_reason"] = reason if reason in TRUNCATION_REASONS else REASON_UNKNOWN
    for key in ("item_count", "result_limit"):
        count = section.get(key)
        if isinstance(count, int) and not isinstance(count, bool) and count >= 0:
            result[key] = count
    return result


def policy_target(value: Any, prefix: str) -> str | None | Literal[False]:
    """A target's bare ID, None for the unset string, or False for an invalid target."""
    if value == "":
        return None
    if not isinstance(value, str):
        return False
    if prefix == "groups/" and value in POLICY_SYSTEM_GROUPS:
        return value
    if not value.startswith(prefix):
        return False
    bare = value[len(prefix) :]
    return bare if policy_unit_id(bare) else False


# The CEL terms a policy query may hold and still be represented by its ``orgUnit`` and ``group`` fields alone. The
# captured id must be a sound id and must name the same unit or group as the field. Google writes the id bare or,
# for some settings (``provisioning.*``), with its resource prefix (``orgUnitId('orgUnits/<id>')``).
_QUERY_ORG_UNIT_TERM = re.compile(
    r"entity\.org_units\.exists\(\s*([A-Za-z_]\w*)\s*,\s*\1\.org_unit_id\s*==\s*orgUnitId\(\s*'(?:orgUnits/)?([A-Za-z0-9][A-Za-z0-9_-]{0,127})'\s*\)\s*\)"
)
_QUERY_GROUP_TERM = re.compile(
    r"entity\.groups\.exists\(\s*([A-Za-z_]\w*)\s*,\s*\1\.group_id\s*==\s*groupId\(\s*'(?:groups/)?([A-Za-z0-9][A-Za-z0-9_-]{0,127})'\s*\)\s*\)"
)
_LICENCE_SKU = r"(?:/product/[A-Za-z0-9-]+/sku/[A-Za-z0-9-]+|CHROMEBOOK-SOFTWARE|GOOGLE-IDENTITY)"
_LICENCE_TERM = re.compile(
    r"(!)?\s*entity\.licenses\.exists\(\s*([A-Za-z_]\w*)\s*,\s*\2\s+in\s*"
    rf"\[\s*'{_LICENCE_SKU}'(?:\s*,\s*'{_LICENCE_SKU}')*\s*\]\s*\)"
)


def policy_query_scope(query: Any, org_unit: Any, group: Any) -> str:
    """What a policy's CEL ``query`` says about its scope, against its raw ``orgUnit`` and ``group`` fields.

    ``targets``: a conjunction (``&&``) of at most one org-unit membership term naming the ``orgUnit`` field's unit
    and at most one group membership term naming the ``group`` field's group, with the group term present exactly
    when the field is. ``licences``: matching targets with Google's include/exclude SKU clauses. ``other``: any scope
    beyond these forms or inconsistent with the helpers. ``unreadable``: not a string of bounded length.
    Only this word is kept; the query text never leaves the minimiser. The word describes the evidence and never
    decides a SCuBA value: Policy API settings are ranked by target and ``sortOrder`` alone, as ScubaGoggles v1.1.0
    ranks them without reading the query (SG:scubagoggles/policy_api.py:752-860), so a licence-scoped setting stands
    for its whole unit (DEC-193). The 2-step verification status reads only ``targets`` policies as unconditional.
    """
    if not isinstance(query, str) or len(query) > POLICY_QUERY_MAX:
        return "unreadable"
    org_id, group_id = policy_target(org_unit, "orgUnits/"), policy_target(group, "groups/")
    org_ids: list[str] = []
    group_ids: list[str] = []
    licence_polarities: set[bool] = set()
    for term in query.split("&&"):
        term = term.strip()
        while term.startswith("(") and term.endswith(")") and _QUERY_ORG_UNIT_TERM.fullmatch(term) is None:
            term = term[1:-1].strip()
        if match := _QUERY_ORG_UNIT_TERM.fullmatch(term):
            org_ids.append(match.group(2))
        elif match := _QUERY_GROUP_TERM.fullmatch(term):
            group_ids.append(match.group(2))
        elif licence := _LICENCE_TERM.fullmatch(term):
            negated = licence.group(1) is not None
            if negated in licence_polarities:
                return "other"
            licence_polarities.add(negated)
        else:
            return "other"
    if len(org_ids) > 1 or (org_ids and org_ids[0] != org_id):
        return "other"
    if group_ids != ([group_id] if isinstance(group_id, str) else []):
        return "other"
    if not org_ids and not group_ids and not licence_polarities:
        return "other"
    return "licences" if licence_polarities else "targets"


def _minimise_target(value: Any, prefix: str) -> Any:
    """A target field: a sound target, ``""`` (unset) or null as read; any other text a constant (still invalid)."""
    if value is None or policy_target(value, prefix) is not False:
        return value
    return "redacted:text"


def policy_query_classification(query: dict[str, Any]) -> str | None:
    """Classify raw CEL or retain the fixed classification from minimised evidence."""
    if "query" in query and query["query"] != "":
        scope = policy_query_scope(query["query"], query.get("orgUnit"), query.get("group"))
        return "unreadable" if "query_scope" in query and scope != query["query_scope"] else scope
    if "query_scope" in query:
        value = query["query_scope"]
        return value if value in POLICY_QUERY_SCOPES else "unreadable"
    return None


def _minimise_policy_query(query: Any) -> Any:
    """``policyQuery`` with its targets and order and the parsed scope of its CEL query; nothing else."""
    if not isinstance(query, dict):
        return None
    result: dict[str, Any] = {}
    for key, prefix in (("orgUnit", "orgUnits/"), ("group", "groups/")):
        if key in query:
            result[key] = _minimise_target(query[key], prefix)
    if "sortOrder" in query:
        result["sortOrder"] = query["sortOrder"] if finite_policy_number(query["sortOrder"]) else None
    if (scope := policy_query_classification(query)) is not None:
        result["query_scope"] = scope
    return result


def _minimise_setting(setting: Any) -> Any:
    """``setting`` with its type and projected value only."""
    if not isinstance(setting, dict):
        return None
    result: dict[str, Any] = {}
    setting_type = setting.get("type")
    if "type" in setting:
        result["type"] = setting_type if policy_value_schema(setting_type) is not None else None
    if "value" in setting:
        result["value"] = minimise_policy_value(setting_type, setting["value"])
    return result


def _is_policy(value: dict[str, Any]) -> bool:
    setting = value.get("setting")
    return isinstance(setting, dict) and isinstance(setting.get("type"), str) and (
        setting["type"].startswith("settings/") or setting["type"] == UNRECOGNISED_POLICY_SETTING
    )


# The raw sections of the Google policies read: both hold Policy API objects, minimised the same way.
POLICY_SECTION_KEYS = ("policySettings", "twoStepVerificationPolicies")


def minimise_policy_settings(policies: Any) -> Any:
    """Cloud Identity policies projected onto the fields the audit reads: no ``customer``, ``name`` or free text.

    Each policy keeps ``type``, ``policyQuery`` (``orgUnit``, ``group``, ``sortOrder`` and ``query_scope``) and
    ``setting`` (``type`` and the projected ``value``). Unreadable fields or rows remain invalid after projection.
    Unrecognised requested settings outside 2SV keep only a fixed type marker.
    """
    if not isinstance(policies, list):
        return None
    result: list[Any] = []
    for policy in policies:
        if not isinstance(policy, dict):
            result.append(None)
            continue
        if policy_is_unrecognised(policy):
            result.append({"setting": {"type": UNRECOGNISED_POLICY_SETTING}})
            continue
        kept: dict[str, Any] = {}
        if "type" in policy:
            kept["type"] = policy["type"] if policy["type"] in POLICY_TYPES else None
        if "policyQuery" in policy:
            kept["policyQuery"] = _minimise_policy_query(policy["policyQuery"])
        if "setting" in policy:
            kept["setting"] = _minimise_setting(policy["setting"])
            if isinstance(kept["setting"], dict) and any(
                key in policy and not isinstance(policy[key], str) for key in ("name", "customer")
            ):
                kept["setting"]["value"] = None
        result.append(kept)
    return result


def minimise_mailbox_settings(settings: dict[str, Any]) -> dict[str, Any]:
    """Graph mailbox settings without the automatic-reply message bodies."""
    result = dict(settings)
    auto_reply = result.get("automaticRepliesSetting")
    if isinstance(auto_reply, dict):
        result["automaticRepliesSetting"] = strip_text_fields(auto_reply, AUTO_REPLY_TEXT_FIELDS)
    return result


def _minimise_ediscovery_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """The ediscovery payload: a ``cases`` list and one ``case_<id>`` section per case read."""
    result = dict(payload)
    result["cases"] = minimise_ediscovery_cases(payload["cases"])
    for name, section in payload.items():
        if isinstance(name, str) and name.startswith("case_") and isinstance(section, dict):
            result[name] = {
                **section,
                **{key: minimise(section[key]) for key, minimise in _EDISCOVERY_CASE_READS.items() if key in section},
            }
    return result


def minimise_user_text(value: Any) -> Any:
    """Copy of any JSON-shaped value with the mailbox text fields removed wherever they appear.

    Keyed on the shape of the data, so it covers a payload whatever collector or replay fixture
    produced it: a ``vacation`` object or any object with ``enableAutoReply``; an object with
    ``sendAsEmail`` (a Gmail send-as entry); any object with an automatic-reply message field. A directory-audit
    event loses the old and new values no rule reads.
    """
    if isinstance(value, list):
        return [minimise_user_text(item) for item in value]
    if not isinstance(value, dict):
        return value
    if is_ca_update(value.get("activityDisplayName")):
        return minimise_ca_audit_row(value)
    if (activity := application_audit_activity(value.get("activityDisplayName"))) is not None:
        return minimise_application_audit_row(value, activity)
    if "activityDisplayName" in value and ("targetResources" in value or "initiatedBy" in value):
        # Imported here because ``breach.mail`` imports this module.
        from .breach import minimise_directory_audit_row

        return minimise_directory_audit_row(value)
    result = {key: minimise_user_text(item) for key, item in value.items()}
    if "enableAutoReply" in result:
        result = strip_text_fields(result, VACATION_TEXT_FIELDS, keep_presence=False)
    if isinstance(result.get("vacation"), dict):
        result["vacation"] = strip_text_fields(result["vacation"], VACATION_TEXT_FIELDS, keep_presence=False)
    if "sendAsEmail" in result:
        result = strip_text_fields(result, SEND_AS_TEXT_FIELDS, keep_presence=False)
    if any(name in result for name in AUTO_REPLY_TEXT_FIELDS):
        result = strip_text_fields(result, AUTO_REPLY_TEXT_FIELDS)
    if _is_device_configuration(result):
        result = _minimise_device_configuration(result)
    for section in DEVICE_CONFIGURATION_SECTION_KEYS:
        if isinstance(result.get(section), (dict, list)):
            result[section] = minimise_device_configurations(result[section])
    for section in SECURITY_ALERT_SECTION_KEYS:
        if isinstance(result.get(section), (dict, list)):
            result[section] = minimise_security_alerts(result[section])
    if isinstance(result.get("evidence"), list) and ("serviceSource" in result or "detectionSource" in result):
        result = project(result, SECURITY_ALERT_FIELDS)  # an alert outside its section (a chunk row)
    if any(name in result for name in _EDISCOVERY_DETAIL_FIELDS):
        result = {key: item for key, item in result.items() if key not in _EDISCOVERY_DETAIL_FIELDS}
    if isinstance(result.get("cases"), dict):
        result = _minimise_ediscovery_payload(result)
    if "conditions" in result and "actions" in result:
        result = minimise_graph_inbox_rule(result)
    if _is_policy(result):
        # A Cloud Identity policy, wherever it sits: no customer id or policy name, address lists become counts and
        # no address or local path is kept.
        (result,) = minimise_policy_settings([result])
    for key in POLICY_SECTION_KEYS:
        if isinstance(result.get(key), dict) and ("value" in result[key] or result[key].get("error") or result[key].get("error_class")):
            # The Google policies payloads, replayed or written: every row, even one that cannot be read, minimised,
            # and only fixed values in the read's outcome markers.
            result[key] = minimise_policy_section(key, result[key])
    if isinstance(result.get("criteria"), dict) and isinstance(result.get("action"), dict):
        # A Gmail filter: its search terms are the owner's; the forward target and labels are what is judged.
        result["criteria"] = strip_text_fields(result["criteria"], GMAIL_FILTER_TEXT_FIELDS, keep_presence=False)
    return result


class _MinimisingChunkWriter:
    """Chunk callback that minimises one section's rows and forwards rollback to the wrapped writer."""

    def __init__(self, chunk_writer: Any, section_key: str, minimise: Callable[[Any], Any]) -> None:
        self._chunk_writer = chunk_writer
        self._section_key = section_key
        self._minimise = minimise

    def __call__(self, collector: Any, key: Any, page_number: Any, rows: Any, meta: Any) -> Any:
        if key == self._section_key:
            rows = self._minimise(rows)
        return self._chunk_writer(collector, key, page_number, rows, meta)

    def __getattr__(self, name: str) -> Any:
        # Everything else, notably ``discard`` for a withheld section, is the wrapped writer's own behaviour.
        if name.startswith("_"):
            raise AttributeError(name)
        return getattr(self._chunk_writer, name)


def minimising_chunk_writer(
    chunk_writer: Any, section_key: str, minimise: Callable[[Any], Any] = minimise_device_configurations
) -> Any:
    """Wrap a chunk callback so the rows of one section are minimised before it sees them.

    The wrapper keeps the wrapped writer's other attributes, so a safety stop can still roll back stored chunks
    through ``discard``; a writer without ``discard`` stays without it.
    """
    if chunk_writer is None:
        return None
    return _MinimisingChunkWriter(chunk_writer, section_key, minimise)
