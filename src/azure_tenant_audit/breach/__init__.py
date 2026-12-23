"""Breach sweep: the signal catalogue, the window and the rule registry.

A breach signal ("was this tenant already compromised?") is answered by ordinary findings, not by a separate engine.
``configs/breach-signals.json`` lists every signal, the rule ids that answer it, the normalised sections it reads and
the parameters its rules share. Rule modules call :func:`register` once per rule function; ``findings.py`` (Microsoft 365)
and ``google_workspace/findings.py`` call :func:`run_rules` once. With nothing registered no finding is produced.

A rule function takes the normalised snapshot and the keyword arguments ``now`` (the run's as-of instant) and
``window_days`` (``--breach-window-days``, recorded as ``rule_parameters.breach_window_days``) and returns finding rows.
Nothing here reads a tenant.
"""
from __future__ import annotations

import argparse
import json
from collections.abc import Callable, Mapping
from datetime import datetime
from functools import lru_cache
from pathlib import Path
from typing import Any

from ..application_audit import (
    application_audit_activity,
    minimise_application_audit_row,
)
from ..capability_gate import _sku_is_active
from ..conditional_access_audit import is_ca_update, minimise_ca_audit_row
from ..resources import resolve_resource_path
from ..tenant_identity import canonical_tenant_uuid

CATALOGUE_PATH = Path("configs/breach-signals.json")
DEFAULT_WINDOW_DAYS = 30
MAX_WINDOW_DAYS = 3650
WINDOW_PARAMETER = "breach_window_days"
PROVIDERS = ("m365", "gws")
RULE_PREFIX = {"m365": "breach.", "gws": "google.breach_"}

# Normalised sections a signal may name. ``breach_audit_events`` (M365) and ``google_breach_events`` (Google) are
# written by the audit-read collectors that land with this catalogue; a signal that names one is not assessed until
# that section is present.
KNOWN_SECTIONS: dict[str, frozenset[str]] = {
    "m365": frozenset(
        {
            "application_consents",
            "application_credential_objects",
            "applications",
            "breach_audit_events",
            "break_glass_assessment",
            "conditional_access_graph",
            "cross_tenant_default_objects",
            "cross_tenant_partner_objects",
            "domain_hybrid_objects",
            "exchange_policy_objects",
            "inbox_rule_objects",
            "mailbox_setting_objects",
            "policies",
            "role_assignments",
            "service_principal_credential_objects",
            "service_principals",
            "cross_tenant_sync_objects",
            "domain_federation_configs",
        }
    ),
    "gws": frozenset(
        {
            "google_breach_events",
            "google_mailbox_settings",
            "google_oauth_grants",
            "google_role_assignments",
            "google_users",
            "google_token_authorize_events",
        }
    ),
}

RuleFunction = Callable[..., list[dict[str, Any]]]
CoverageCheck = Callable[..., tuple[dict[str, str], dict[str, str]]]
_REGISTRY: dict[str, list[RuleFunction]] = {provider: [] for provider in PROVIDERS}
_COVERAGE_CHECKS: dict[str, list[CoverageCheck]] = {provider: [] for provider in PROVIDERS}
_SIGNAL_CONTEXT: dict[str, Callable[..., list[dict[str, str]]]] = {}


def window_days(source: Any = None) -> int:
    """The breach window in days: an integer, else ``breach_window_days`` of a mapping, else the default of 30.

    ``source`` is ``None``, a positive integer, or a mapping that carries ``breach_window_days`` (the manifest's
    ``rule_parameters``). A missing, non-integer or non-positive value reads as the default, never as a zero window.
    """
    value = source.get(WINDOW_PARAMETER) if isinstance(source, Mapping) else source
    if isinstance(value, int) and not isinstance(value, bool) and value >= 1:
        return value
    return DEFAULT_WINDOW_DAYS


def window_days_arg(value: str) -> int:
    """argparse type for ``--breach-window-days``: a whole number of days from 1 to 3650."""
    try:
        days = int(value)
    except ValueError:
        days = 0
    if not 1 <= days <= MAX_WINDOW_DAYS:
        raise argparse.ArgumentTypeError(f"must be a whole number of days from 1 to {MAX_WINDOW_DAYS}")
    return days


def register(rule_fn: RuleFunction, *, provider: str = "m365") -> RuleFunction:
    """Add a rule function to a provider's registry (usable as a decorator). Registering twice is a no-op."""
    if provider not in _REGISTRY:
        raise ValueError(f"Unknown breach provider '{provider}'.")
    if rule_fn not in _REGISTRY[provider]:
        _REGISTRY[provider].append(rule_fn)
    return rule_fn


def register_coverage(check: CoverageCheck, *, provider: str = "m365") -> CoverageCheck:
    """Register a report check returning per-rule gaps and partials for the snapshot, window_days and now."""
    if check not in _COVERAGE_CHECKS[provider]:
        _COVERAGE_CHECKS[provider].append(check)
    return check


def coverage_checks(provider: str) -> tuple[CoverageCheck, ...]:
    return tuple(_COVERAGE_CHECKS[provider])


def register_context(signal_id: str, rows: Callable[..., list[dict[str, str]]]) -> None:
    """Register the function that points a signal's report row at evidence its rules did not judge."""
    _SIGNAL_CONTEXT[signal_id] = rows


def signal_context(signal_id: str, snapshot: dict[str, Any], *, now: datetime, window_days: int) -> list[dict[str, str]]:
    rows = _SIGNAL_CONTEXT.get(signal_id)
    return rows(snapshot, now=now, window_days=window_days) if rows else []


def run_rules(
    snapshot: dict[str, Any],
    *,
    provider: str = "m365",
    now: datetime,
    window: int | None = None,
) -> list[dict[str, Any]]:
    """Every registered rule's findings for ``provider``, in registration order. Empty when nothing is registered."""
    days = window_days(window)
    findings: list[dict[str, Any]] = []
    for rule_fn in _REGISTRY.get(provider, ()):
        findings.extend(rule_fn(snapshot, now=now, window_days=days))
    return findings


def is_breach_rule(rule_id: str) -> bool:
    """Whether a rule id belongs to the breach family (``breach.*`` or ``google.breach_*``)."""
    return any(rule_id.startswith(prefix) for prefix in RULE_PREFIX.values())


def validate_catalogue(payload: Mapping[str, Any]) -> list[dict[str, Any]]:
    """The catalogue's signals, or ``ValueError`` when an id repeats, a provider or section is unknown, or a rule id is misnamed."""
    signals = payload.get("signals")
    if not isinstance(signals, list) or not signals:
        raise ValueError("breach catalogue has no signals")
    seen_signals: set[str] = set()
    seen_rules: set[str] = set()
    for signal in signals:
        if not isinstance(signal, dict):
            raise ValueError("breach catalogue signal is not an object")
        signal_id = signal.get("id")
        provider = signal.get("provider")
        if not isinstance(signal_id, str) or not signal_id:
            raise ValueError("breach catalogue signal has no id")
        if signal_id in seen_signals:
            raise ValueError(f"breach catalogue repeats signal id '{signal_id}'")
        seen_signals.add(signal_id)
        if provider not in PROVIDERS:
            raise ValueError(f"breach signal '{signal_id}' has unknown provider '{provider}'")
        if signal.get("wave") not in (1, 2):
            raise ValueError(f"breach signal '{signal_id}' has no wave 1 or 2")
        unknown = [name for name in signal.get("required_sections") or [] if name not in KNOWN_SECTIONS[provider]]
        if unknown:
            raise ValueError(f"breach signal '{signal_id}' names unknown sections {unknown}")
        if not signal.get("rule_ids") and not signal.get("supporting_rule_ids"):
            raise ValueError(f"breach signal '{signal_id}' has no rule that answers it")
        for key in ("rule_ids", "supporting_rule_ids"):
            for rule_id in signal.get(key) or []:
                if rule_id in seen_rules:
                    raise ValueError(f"breach catalogue repeats rule id '{rule_id}'")
                seen_rules.add(rule_id)
                if key != "supporting_rule_ids" and not rule_id.startswith(RULE_PREFIX[provider]):
                    raise ValueError(f"breach rule id '{rule_id}' does not start with '{RULE_PREFIX[provider]}'")
    return signals


@lru_cache(maxsize=1)
def _load() -> tuple[dict[str, Any], ...]:
    payload = json.loads(resolve_resource_path(CATALOGUE_PATH).read_text(encoding="utf-8"))
    return tuple(validate_catalogue(payload))


def catalogue(provider: str | None = None) -> list[dict[str, Any]]:
    """The validated signals (copies), optionally only one provider's."""
    return [json.loads(json.dumps(signal)) for signal in _load() if provider in (None, signal["provider"])]


def signal_parameters(signal_id: str) -> dict[str, Any]:
    """A signal's catalogue parameters, copied for its rules and evidence readers."""
    parameters = next((signal["parameters"] for signal in _load() if signal["id"] == signal_id), {})
    return json.loads(json.dumps(parameters))


def audit_activities(provider: str = "m365") -> tuple[str, ...]:
    """Directory-audit activity names the breach-sweep read asks for: every signal's ``audit_activities`` parameter.

    The catalogue is the single list; the collector and the rules read the names from here, in catalogue order.
    """
    names: dict[str, None] = {}
    for signal in catalogue(provider):
        for name in (signal.get("parameters") or {}).get("audit_activities") or []:
            names[str(name)] = None
    return tuple(names)


# Entra keeps directory audit events 7 days on Free and 30 days on P1/P2
# (https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-reports-data-retention).
# An unknown licence reads as the conservative 7.
ENTRA_FREE_RETENTION_DAYS = 7
ENTRA_PREMIUM_RETENTION_DAYS = 30
_PREMIUM_PLANS = frozenset({"AAD_PREMIUM", "AAD_PREMIUM_P2"})


def entra_licence_retention_days(licensing: Any) -> int | None:
    """Directory-audit retention the licence shows: 30 for an Entra P1/P2 plan on an active SKU, 7 otherwise.

    A SKU counts only when its ``capabilityStatus`` is empty, Enabled or Warning (as the Intune gate reads it).

    ``None`` when the licence is unknown (a missing, failed or unreadable ``subscribedSkus`` read, or any SKU that is
    not an object with a list of named service plans): the caller then uses the conservative 7 and labels it a
    default, never a licence fact.
    """
    section = licensing.get("subscribedSkus") if isinstance(licensing, Mapping) else None
    if not isinstance(section, Mapping) or section.get("error") or not isinstance(section.get("value"), list):
        return None
    premium = False
    for sku in section["value"]:
        plans = sku.get("servicePlans") if isinstance(sku, Mapping) else None
        # A SKU that is not an object with a list of named plans (``[{}]``, say) is unreadable: the licence is unknown.
        if not isinstance(plans, list) or not all(
            isinstance(plan, Mapping) and isinstance(plan.get("servicePlanName"), str) and plan["servicePlanName"]
            for plan in plans
        ):
            return None
        # A lapsed SKU (Suspended, Deleted, LockedOut) still lists its plans as provisioned but grants no retention.
        premium = premium or _sku_is_active(sku) and any(
            plan["servicePlanName"].upper() in _PREMIUM_PLANS
            and str(plan.get("provisioningStatus") or "").lower() != "disabled"
            for plan in plans
        )
    return ENTRA_PREMIUM_RETENTION_DAYS if premium else ENTRA_FREE_RETENTION_DAYS


def entra_retention_days(licensing: Any) -> int:
    """Directory-audit retention in days from the ``licensing`` payload: 30 for an Entra P1/P2 plan, else 7.

    A missing, failed or unreadable ``subscribedSkus`` read is an unknown licence and reads as 7, never 30.
    """
    known = entra_licence_retention_days(licensing)
    return ENTRA_FREE_RETENTION_DAYS if known is None else known


# Only domain authentication and federation properties retain old and new text values. Conditional Access changes
# and application audit changes retain projections instead. Other modified properties can carry secrets or content.
BREACH_AUDIT_VALUE_PROPERTIES = frozenset(
    {
        "authenticationtype",
        "issueruri",
        "passivelogonuri",
        "activelogonuri",
        "federationbrandname",
    }
)
BREACH_AUDIT_VALUE_LIMIT = 256

# https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities
CROSS_TENANT_PARTNER_ADD = "Add a partner to cross-tenant access setting"


def cross_tenant_partner_audit_value(value: Any) -> str | None:
    # Microsoft identifies the added tenant through modifiedProperties[].newValue for the tenantId property.
    # https://learn.microsoft.com/en-us/entra/architecture/multi-tenant-common-considerations#monitor-your-multitenant-environment
    if not isinstance(value, str) or len(value) > 64:
        return None
    value = value.strip()
    if value.startswith('"'):
        try:
            value = json.loads(value)
        except ValueError:
            return None
    return canonical_tenant_uuid(value)


def sanitise_audit_row(item: Any) -> dict[str, Any] | None:
    """A directory-audit row cut to the fields the breach rules read, or ``None`` for a row with no id.

    Kept: id, time, activity name, category, result, the initiator's ids, each target's id and its modified property
    names, and old/new values only for :data:`BREACH_AUDIT_VALUE_PROPERTIES` (cut to :data:`BREACH_AUDIT_VALUE_LIMIT`).
    Conditional Access and application changes retain only event metadata and their per-target projections.
    The cross-tenant partner-add activity also keeps a validated new tenant UUID from the ``tenantId`` property.
    Dropped: user principal names, display names, IP addresses, additional details and every other value. Applied
    before the raw write, so raw evidence and the offline sample copy never hold more than the normalised section.
    """
    if not isinstance(item, Mapping) or not isinstance(item.get("id"), str) or not item["id"]:
        return None
    if is_ca_update(item.get("activityDisplayName")):
        return minimise_ca_audit_row(item)
    if (activity := application_audit_activity(item.get("activityDisplayName"))) is not None:
        return minimise_application_audit_row(item, activity)
    out: dict[str, Any] = {
        key: item[key]
        for key in ("id", "activityDateTime", "activityDisplayName", "category", "result")
        if isinstance(item.get(key), str)
    }
    initiated = item.get("initiatedBy") if isinstance(item.get("initiatedBy"), Mapping) else {}
    kept_initiator: dict[str, Any] = {}
    for kind, fields in (("user", ("id",)), ("app", ("servicePrincipalId", "appId"))):
        actor = initiated.get(kind) if isinstance(initiated.get(kind), Mapping) else None
        if actor is not None:
            kept_initiator[kind] = {f: actor[f] for f in fields if isinstance(actor.get(f), str)}
    if kept_initiator:
        out["initiatedBy"] = kept_initiator
    targets: list[dict[str, Any]] = []
    raw_targets = item.get("targetResources")
    for target in raw_targets if isinstance(raw_targets, list) else ():
        if not isinstance(target, Mapping):
            continue
        entry: dict[str, Any] = {"id": target["id"]} if isinstance(target.get("id"), str) else {}
        props: list[dict[str, Any]] = []
        raw_properties = target.get("modifiedProperties")
        for prop in raw_properties if isinstance(raw_properties, list) else ():
            if not isinstance(prop, Mapping) or not prop.get("displayName"):
                continue
            name = str(prop["displayName"])
            kept: dict[str, Any] = {"displayName": name}
            if name.replace(" ", "").lower() in BREACH_AUDIT_VALUE_PROPERTIES:
                for field in ("oldValue", "newValue"):
                    if isinstance(prop.get(field), str):
                        kept[field] = prop[field][:BREACH_AUDIT_VALUE_LIMIT]
            elif name == "tenantId" and out.get("activityDisplayName") == CROSS_TENANT_PARTNER_ADD:
                if (partner_id := cross_tenant_partner_audit_value(prop.get("newValue"))) is not None:
                    kept["newValue"] = partner_id
            props.append(kept)
        if props:
            entry["modifiedProperties"] = props
        targets.append(entry)
    if targets:
        out["targetResources"] = targets
    return out


# The role and app-permission properties ``security.privilege_change_event`` reads (``findings``).
_PRIVILEGE_VALUE_PROPERTIES = frozenset(
    {"role.displayname", "roledefinition.displayname", "role.templateid", "approle.value"}
)


def minimise_directory_audit_row(item: Mapping[str, Any]) -> dict[str, Any]:
    """A directory-audit row of the ordinary event sample, cut to the fields the audit reads.

    Old and new values can hold a changed phone number, address or other profile value, so they are kept only for the
    role, app-permission, domain and partner properties a rule reads. Every other modified property keeps its name.
    Additional details are dropped.
    """
    out = {
        key: item[key]
        for key in ("id", "activityDateTime", "activityDisplayName", "category", "result", "loggedByService", "initiatedBy")
        if key in item
    }
    raw_targets = item.get("targetResources")
    targets: list[dict[str, Any]] = []
    for target in raw_targets if isinstance(raw_targets, list) else ():
        if not isinstance(target, Mapping):
            continue
        entry = {key: target[key] for key in ("id", "type", "displayName", "userPrincipalName", "groupType") if key in target}
        raw_properties = target.get("modifiedProperties")
        props: list[dict[str, Any]] = []
        for prop in raw_properties if isinstance(raw_properties, list) else ():
            if not isinstance(prop, Mapping) or not prop.get("displayName"):
                continue
            name = str(prop["displayName"])
            kept: dict[str, Any] = {"displayName": name}
            if name.lower() in _PRIVILEGE_VALUE_PROPERTIES or name.replace(" ", "").lower() in BREACH_AUDIT_VALUE_PROPERTIES:
                kept.update({field: prop[field] for field in ("oldValue", "newValue") if field in prop})
            elif name == "tenantId" and item.get("activityDisplayName") == CROSS_TENANT_PARTNER_ADD:
                if (partner_id := cross_tenant_partner_audit_value(prop.get("newValue"))) is not None:
                    kept["newValue"] = partner_id
            props.append(kept)
        if props:
            entry["modifiedProperties"] = props
        targets.append(entry)
    if "targetResources" in item:
        out["targetResources"] = targets
    return out


# Section-level fields a breach-audit section may carry, by type; everything else is dropped before a raw write.
_SECTION_TEXT_FIELDS = (
    "window_start", "window_end", "covered_start", "retention_basis", "not_assessed_reason", "error_class",
    "truncation_reason",
)
_SECTION_INT_FIELDS = ("retention_days", "breach_window_days", "item_count", "malformed_rows")
_SECTION_BOOL_FIELDS = ("retention_limited", "collection_truncated")
_SECTION_TIME_FIELDS = ("covered_start",)
_RETENTION_BASES = frozenset({"licence", "default"})
_ACTIVITY_STATUSES = frozenset({"ok", "partial", "failed"})
_TOKEN_LIMIT = 64
# A replayed section that names an error (free text) with no error class: it stays the failed read it was.
READ_FAILED = "read_failed"


def _token(value: Any) -> str | None:
    """A short printable code or timestamp; anything else (free text that could carry a name) is dropped."""
    if isinstance(value, str) and value and len(value) <= _TOKEN_LIMIT and value.isprintable() and "@" not in value:
        return value
    return None


def _count(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def _is_time(value: str) -> bool:
    try:
        datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return False
    return True


def _activity(item: Any) -> dict[str, Any] | None:
    """One stream outcome in the collector's shape, or ``None`` when any part of it is not that shape."""
    if not isinstance(item, Mapping) or not isinstance(item.get("activity"), str) or not item["activity"]:
        return None
    status = item.get("status")
    if not isinstance(status, str) or status not in _ACTIVITY_STATUSES:
        return None
    count, cut = item.get("item_count", 0), item.get("collection_truncated", False)
    if _count(count) is None or not isinstance(cut, bool):
        return None
    entry: dict[str, Any] = {
        "activity": item["activity"][:_TOKEN_LIMIT * 2], "status": status, "item_count": count, "collection_truncated": cut,
    }
    if "error_class" in item and item["error_class"] is not None:
        if (code := _token(item["error_class"])) is None:
            return None
        entry["error_class"] = code
    return entry


def sanitise_audit_section(section: Any) -> dict[str, Any]:
    """The breach-audit section cut to its allowlist, for the raw write, the offline sample copy and normalisation.

    Rows go through :func:`sanitise_audit_row`; a row that is not an object or has no id is counted in
    ``malformed_rows``, never kept. Strict shape: a section that is not an object, a ``value`` that is present but
    not a list, or any listed field, stream, status or flag that is present but not exactly the type and form the
    collector writes (a ``"true"`` flag, a list status, an unparseable ``covered_start``, an unknown retention basis)
    carries no rows and reads ``not_assessed`` (``malformed_section`` or ``malformed_value``): its content is never
    copied. A failed read keeps its error class; a replayed section that names an ``error`` with no class keeps the
    failure as ``read_failed``. Free text (``error``) and every unlisted key are dropped.
    """
    if not isinstance(section, Mapping):
        return {"value": [], "not_assessed_reason": "malformed_section", "error_class": "malformed_response"}
    out: dict[str, Any] = {}
    malformed = False

    def present(key: str) -> bool:
        return key in section and section[key] is not None

    for key in _SECTION_TEXT_FIELDS:
        if (text := _token(section.get(key))) is not None:
            out[key] = text
        elif present(key):
            malformed = True
    for key in _SECTION_TIME_FIELDS:
        if key in out and not _is_time(out[key]):
            malformed = True
            del out[key]
    if "retention_basis" in out and out["retention_basis"] not in _RETENTION_BASES:
        malformed = True
        del out["retention_basis"]
    for key in _SECTION_INT_FIELDS:
        if (number := _count(section.get(key))) is not None and (key != "retention_days" or number >= 1):
            out[key] = number
        elif present(key):
            malformed = True
    for key in _SECTION_BOOL_FIELDS:
        if isinstance(section.get(key), bool):
            out[key] = section[key]
        elif present(key):
            malformed = True
    activities: list[dict[str, Any]] = []
    raw_activities = section.get("activities")
    if present("activities") and not isinstance(raw_activities, list):
        malformed = True
    for item in raw_activities if isinstance(raw_activities, list) else ():
        if (entry := _activity(item)) is None:
            malformed = True
        else:
            activities.append(entry)
    out["activities"] = activities
    if section.get("error") and "error_class" not in out:
        # The failure survives the loss of its free text: the coverage row and the rules read it failed or partial.
        out["error_class"] = READ_FAILED
    if malformed:
        out.setdefault("not_assessed_reason", "malformed_section")
        out["error_class"] = "malformed_response"
        out["value"] = []
        return out
    values = section.get("value")
    if not isinstance(values, list):
        # A failed read (an error class and no rows) stays the failed read it was; anything else is malformed.
        if not (values is None and "error_class" in out):
            out.update(not_assessed_reason="malformed_value", error_class="malformed_response")
        out["value"] = []
        return out
    rows = [sanitise_audit_row(item) for item in values]
    out["value"] = [row for row in rows if row is not None]
    dropped = len(values) - len(out["value"])
    if dropped:
        out["malformed_rows"] = (out.get("malformed_rows") or 0) + dropped
    return out


# Explicit, in the order the registry has always had (alphabetical): each module's ``register`` calls run on import, and
# a static import keeps every rule module traceable. They sit last because they import this package's names.
from . import (  # noqa: E402, F401, I001
    conditional_access,
    consent,
    credentials,
    cross_tenant_sync,
    domains,
    federation,
    mail,
    partners,
    report,
)
