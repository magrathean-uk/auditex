"""GWS setting-change events of the parity tenant model (plan slice E5).

``gws_setting_events`` is the rule-input section of the value-rule vectors: a log window and the Reports API setting
events inside it (``time``, ``event``, ``setting``, ``new_value``, ``unit``, ``application``). The events kind judges
a setting from the last event per unit, so the builder writes chains: several events on one setting at one or more
units, deletes, ties at the same instant, a group-scoped event and events at the retention edge of the window.
:func:`render_events` renders the section as the raw ``google_setting_events`` payload, Reports activity rows with
``SETTING_NAME``, ``NEW_VALUE``, ``APPLICATION_NAME`` (the setting's service), ``ORG_UNIT_NAME`` (the unit's name, as Reports writes it) or ``GROUP_EMAIL`` parameters, in section order.

The setting vocabulary is the shipped one, copied here because the generator imports nothing from ``src/``; a test
compares it with ``auditex.google_workspace.collectors``.
"""
from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from typing import Any

from ..core import iso
from .draw import Draw, Mix
from .gws_directory import (
    GROUP_PREFIX,
    NOT_COLLECTED,
    ROOT_UNIT,
    group_id,
    not_collected,
    org_unit_name,
    pick_known,
    unread,
)
from .model import REGISTRY, BuildContext

WINDOW_DAYS = 184  # Reports keeps admin events about six months
CHANGE, DELETE, TOGGLE = "CHANGE_APPLICATION_SETTING", "DELETE_APPLICATION_SETTING", "TOGGLE_CAA_ENABLEMENT"
ON_OFF = ("true", "false")
SETTINGS = {
    "CalendarNonRegionalizedFunctionalityStateSettingsProto state": ("ENABLED", "DISABLED"),
    "DocsNonRegionalizedFunctionalityStateSettingsProto state": ("ENABLED", "DISABLED"),
    "GmailNonRegionalizedFunctionalityStateSettingsProto state": ("ENABLED", "DISABLED"),
    "ChatNonRegionalizedFunctionalityStateSettingsProto state": ("ENABLED", "DISABLED"),
    "MeetNonRegionalizedFunctionalityStateSettingsProto state": ("ENABLED", "DISABLED"),
    "GeminiNonRegionalizedFunctionalityStateSettingsProto state": ("ENABLED", "DISABLED"),
    "ContentReportingProto one_on_one_reporting": ("CONTENT_REPORTING_STATE_ENABLED", "CONTENT_REPORTING_STATE_DISABLED"),
    "ContentReportingProto group_chat_reporting": ("CONTENT_REPORTING_STATE_ENABLED", "CONTENT_REPORTING_STATE_DISABLED"),
    "ContentReportingProto room_reporting": ("CONTENT_REPORTING_STATE_ENABLED", "CONTENT_REPORTING_STATE_DISABLED"),
    "ContentReportingProto room_restrictions": ("SPACE_RESTRICTIONS_DISCOVERABLE_SPACES_ONLY", "SPACE_RESTRICTIONS_NO_RESTRICTIONS"),
    "SsoPolicyProto challenge_selection_behavior": ("BYPASS_ADDITIONAL_CHALLENGES", "PERFORM_CHALLENGE_SELECTION"),
    "SsoPolicyProto sso_profile_challenge_selection_behavior": (
        "SSO_PROFILES_BYPASS_ADDITIONAL_CHALLENGES", "SSO_PROFILES_PERFORM_CHALLENGE_SELECTION"),
    "BardNonDuetEnablementProto enable_bard_non_duet_access": ON_OFF,
    "Beta Gemini Features Beta Features enabled": ON_OFF,
    "GenAiAlphaSettingsProto alpha_enabled": ON_OFF,
    "OutOfDomainWarningProto disable_untrusted_recipient_warning": ON_OFF,
    "AttachmentDeepScanningSettingsProto deep_scanning_enabled": ON_OFF,
    "MeetGenAiSmartNotesDocAccessProto manage_smart_notes_doc_access": ON_OFF,
    "MeetGenAiSmartNotesDocAccessProto default_smart_notes_doc_access": ("EVERYONE", "HOSTS_AND_COHOSTS_ONLY", "IN_DOMAIN"),
    # Chat's reporting categories (CHAT.5.2), as the Reports API lists them: every category, a few, none.
    "ContentReportingProto report_types": tuple("[" + ", ".join(f"system_violation: {c}" for c in cats) + "]" for cats in (
        ("CONFIDENTIAL_INFORMATION", "DISCRIMINATION", "EXPLICIT_CONTENT", "HARASSMENT", "OTHER", "SENSITIVE_INFORMATION",
         "SPAM"),
        ("HARASSMENT", "SPAM", "OTHER"), ())),
}
# Settings a rule reads together at the top unit (every slot must have a current event): a tenant that configured the
# whole family, with the compliant value of each (ASSUREDCONTROLS.2.1 data regions, CHAT.5.1 and 5.2 reporting).
FAMILIES = (
    {f"{app}NonRegionalizedFunctionalityStateSettingsProto state": "DISABLED"
     for app in ("Calendar", "Docs", "Gmail", "Chat", "Meet", "Gemini")},
    {"ContentReportingProto one_on_one_reporting": "CONTENT_REPORTING_STATE_ENABLED",
     "ContentReportingProto group_chat_reporting": "CONTENT_REPORTING_STATE_ENABLED",
     "ContentReportingProto room_reporting": "CONTENT_REPORTING_STATE_ENABLED",
     "ContentReportingProto room_restrictions": "SPACE_RESTRICTIONS_NO_RESTRICTIONS",
     "ContentReportingProto report_types": None},  # None: the first value of SETTINGS (every category)
)
FAMILY_SHARE = 0.08
# The Reports API writes the service a setting belongs to as APPLICATION_NAME on every setting event. ScubaGoggles routes
# each CHANGE, CREATE or DELETE_APPLICATION_SETTING event to a product by it (provider.py:1041-1051), so an event
# without one is invisible to upstream. Each value is the first entry of the product's list there
# (provider.py:1005-1035) and one the shipped collector keeps; a test checks the second.
APPLICATIONS = {
    "CalendarNonRegionalizedFunctionalityStateSettingsProto state": "Data regions",
    "DocsNonRegionalizedFunctionalityStateSettingsProto state": "Data regions",
    "GmailNonRegionalizedFunctionalityStateSettingsProto state": "Data regions",
    "ChatNonRegionalizedFunctionalityStateSettingsProto state": "Data regions",
    "MeetNonRegionalizedFunctionalityStateSettingsProto state": "Data regions",
    "GeminiNonRegionalizedFunctionalityStateSettingsProto state": "Data regions",
    "ContentReportingProto one_on_one_reporting": "Google Chat",
    "ContentReportingProto group_chat_reporting": "Google Chat",
    "ContentReportingProto room_reporting": "Google Chat",
    "ContentReportingProto room_restrictions": "Google Chat",
    "SsoPolicyProto challenge_selection_behavior": "Security",
    "SsoPolicyProto sso_profile_challenge_selection_behavior": "Security",
    "BardNonDuetEnablementProto enable_bard_non_duet_access": "Gemini app",
    "Beta Gemini Features Beta Features enabled": "Gemini app",
    "GenAiAlphaSettingsProto alpha_enabled": "Gemini app",
    "OutOfDomainWarningProto disable_untrusted_recipient_warning": "Gmail",
    "AttachmentDeepScanningSettingsProto deep_scanning_enabled": "Gmail",
    "MeetGenAiSmartNotesDocAccessProto manage_smart_notes_doc_access": "Google Meet",
    "MeetGenAiSmartNotesDocAccessProto default_smart_notes_doc_access": "Google Meet",
    "ContentReportingProto report_types": "Google Chat",
}
EVENT_KEYS = ("time", "event", "setting", "new_value", "unit", "application")
STAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
TIE_SHARE = 0.5  # of the boundary share: a tenant gets one tied pair
READ_FAILED = 0.05  # of the boundary share: the events read failed (after the not-collected draw, so no value moves)
UNRECOGNISED = "unrecognised"  # what the collector writes for a value outside the setting's vocabulary


def _event(time: str, event: str, setting: str | None, value: str | None, unit: str | None) -> dict[str, Any]:
    return {"time": time, "event": event, "setting": setting, "new_value": value, "unit": unit, "application": None}


def _window(ctx: BuildContext) -> tuple[str, str]:
    end = ctx.as_of.replace(hour=0, minute=0, second=0, microsecond=0)
    return iso(end - timedelta(days=WINDOW_DAYS)), iso(end)


def _chain(ctx: BuildContext, setting: str, units: list[str]) -> list[dict[str, Any]]:
    """Events for one setting: per chosen unit a short time-ordered run, now and then a delete, a tie or an edge time."""
    rng = ctx.rng
    values = SETTINGS[setting]
    first = ctx.as_of.replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=WINDOW_DAYS)
    span = WINDOW_DAYS * 86400
    out: list[dict[str, Any]] = []
    for unit in units:
        moments = sorted(rng.sample(range(3600, span - 3600), rng.randint(1, 3)))
        for second in moments:
            stamp = iso(first + timedelta(seconds=second))
            roll = rng.random()
            if roll < 0.15:
                out.append(_event(stamp, DELETE, setting, None, unit))
            else:
                out.append(_event(stamp, CHANGE, setting, rng.choice(values), unit))
    return out


def build_events(ctx: BuildContext) -> dict[str, Any]:
    rng = ctx.rng
    start, end = _window(ctx)
    units = [ROOT_UNIT, *(ctx.shared.get("units") or [])]
    groups = list(ctx.shared.get("groups") or [])
    events: list[dict[str, Any]] = []
    for setting in rng.sample(sorted(SETTINGS), rng.randint(1, 4)):
        scope = rng.sample(units, rng.randint(1, min(3, len(units))))
        if groups and rng.random() < 0.2:
            scope.append(rng.choice(groups))
        events.extend(_chain(ctx, setting, scope))
    if rng.random() < 0.15:  # TOGGLE_CAA_ENABLEMENT has no setting and no unit: one domain-wide switch
        stamp = iso(ctx.as_of.replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=rng.randint(1, 150)))
        events.append(_event(stamp, TOGGLE, None, rng.choice(("ENABLED", "DISABLED")), None))
    if rng.random() < FAMILY_SHARE:
        # The whole family set at the top unit after anything else above, mostly compliant, now and then one value off.
        family = rng.choice(FAMILIES)
        last = datetime.strptime(end, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC) - timedelta(hours=rng.randint(2, 48))
        for number, (setting, good) in enumerate(sorted(family.items())):
            value = SETTINGS[setting][0] if good is None else good
            if rng.random() < 0.1:
                value = rng.choice(SETTINGS[setting])
            events.append(_event(iso(last + timedelta(seconds=number)), CHANGE, setting, value, ROOT_UNIT))
    events = _apart([_drawn(ctx, event, units, groups, start, end) for event in events], end)
    events.sort(key=lambda e: e["time"])  # a listing is in time order; stable, so ties keep their order
    _tie(ctx, events)
    if not_collected(ctx):
        return dict(NOT_COLLECTED)
    if rng.random() < ctx.drawer.mix.boundary * READ_FAILED:
        # The read failed: the collector's error envelope, which the projection reads as an incomplete read (the
        # rules' ``event_read_incomplete``); the not-collected marker above is the model-only twin (gws_model_only).
        ctx.drawer.draws.append(Draw(ctx.section, "complete", "boundary", "read_failed"))
        return {"complete": False, "window_start": start, "window_end": end, "events": []}
    return {"complete": True, "window_start": start, "window_end": end, "events": events}


def read_failed(section: dict[str, Any]) -> bool:
    return section.get("complete") is False and section.get("events") == []


def _carryable(event: dict[str, Any]) -> bool:
    """A change or delete names one setting of the vocabulary; the domain-wide toggle names none; the stamp is whole seconds."""
    if not (isinstance(event["time"], str) and STAMP.fullmatch(event["time"])):
        return False
    if event["event"] == TOGGLE:
        return event["setting"] is None
    return event["event"] in (CHANGE, DELETE) and event["setting"] in SETTINGS


def _apart(events: list[dict[str, Any]], end: str) -> list[dict[str, Any]]:
    """Move an accidental collision (pooled rows share their stamps) one second on: a tie is a deliberate draw."""
    taken: set[tuple[Any, Any, str]] = set()
    for event in events:
        moment = datetime.strptime(event["time"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
        while (event["setting"], event["unit"], iso(moment)) in taken:
            moment += timedelta(seconds=1)
        if iso(moment) > end:  # nothing is listed past the window: move back instead
            moment = datetime.strptime(event["time"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
            while (event["setting"], event["unit"], iso(moment)) in taken:
                moment -= timedelta(seconds=1)
        event["time"] = iso(moment)
        taken.add((event["setting"], event["unit"], event["time"]))
    return events


def _tie(ctx: BuildContext, events: list[dict[str, Any]]) -> None:
    """Boundary draw: a second event for one setting and unit at the same instant with another value. ScubaGoggles'
    own latest-event rule has no single answer there, so such a tenant is where the two sides can part."""
    changes = [e for e in events if e["event"] == CHANGE]
    if not changes or ctx.rng.random() >= ctx.drawer.mix.boundary * TIE_SHARE:
        # Only a change carries a value to disagree on: a deletion with a NEW_VALUE is no event Reports returns.
        return
    base = ctx.rng.choice(changes)
    twin = dict(base)
    twin["new_value"] = ctx.rng.choice([v for v in _vocabulary(base) if v != base["new_value"]] or [UNRECOGNISED])
    events.insert(events.index(base) + 1, twin)
    ctx.drawer.draws.append(Draw(ctx.section, "events[]", "boundary", "tied_rows"))


def _vocabulary(event: dict[str, Any]) -> tuple[str, ...]:
    return SETTINGS.get(event["setting"] or "", ("ENABLED", "DISABLED") if event["event"] == TOGGLE else ())


def _drawn(
    ctx: BuildContext, event: dict[str, Any], units: list[str], groups: list[str], start: str, end: str,
) -> dict[str, Any]:
    """One event through the drawer: a pooled whole row, then a field's own boundary draw. Only a row the raw side can
    carry stays, mapped onto this tenant's units; a value outside the setting's vocabulary is what the collector would
    write for it (``unrecognised``), so the model holds what the offline path reads."""
    original, window = dict(event), (start, end)
    pooled = ctx.pick("events[]", event, container=True)
    if isinstance(pooled, dict) and set(pooled) == set(EVENT_KEYS) and isinstance(pooled["event"], str) and pooled["event"]:
        unit = pooled["unit"]
        event = {**pooled, "unit": None if unit is None else pick_known(unit, [*units, *groups], "e"), "application": None}
    elif pooled is not event:
        ctx.drawer.draws.pop()
    if not _carryable(event):  # an event the raw side cannot carry (no setting to delete, an unknown name): keep ours
        event = dict(original)
    drawn = ctx.pick("events[].time", event["time"])  # a pooled time, or an edge of the window or of retention
    if isinstance(drawn, str) and STAMP.fullmatch(drawn):
        event["time"] = drawn
    else:
        ctx.drawer.draws.pop()
    if not window[0] <= event["time"] <= window[1]:  # Reports returns nothing outside the window it was asked for
        event["time"] = original["time"]
    if event["new_value"] is not None:  # boundary only: a pooled value would come from another setting's vocabulary
        saved = ctx.drawer.mix
        ctx.drawer.mix = Mix(0.0, saved.pool + saved.default, saved.boundary)
        try:
            drawn = ctx.pick("events[].new_value", event["new_value"])
        finally:
            ctx.drawer.mix = saved
        if isinstance(drawn, str):
            event["new_value"] = drawn
        else:
            ctx.drawer.draws.pop()
    value = event["new_value"]
    if event["event"] != DELETE and (value is None or value not in _vocabulary(event)):
        event["new_value"] = UNRECOGNISED
    if event["event"] == DELETE:
        event["new_value"] = None
    event["application"] = APPLICATIONS.get(event["setting"] or "")  # the domain-wide toggle names no setting: none
    return event


def render_events(sections: dict[str, Any]) -> dict[str, Any]:
    section = sections["gws_setting_events"]
    if unread(section) or read_failed(section):
        return {"google_setting_events": {"settingEvents": {"error": "Forbidden", "error_class": "insufficient_permissions"}}}
    domain = sections["gws_directory"]["domain"]
    units = set(sections["gws_tenant"]["org_units"])
    customer = sections["gws_directory"]["customer"]
    rows = []
    for number, event in enumerate(section["events"]):
        parameters: list[dict[str, Any]] = []
        if event.get("setting") is not None:
            parameters.append({"name": "SETTING_NAME", "value": event["setting"]})
        if event.get("new_value") is not None:
            parameters.append({"name": "NEW_VALUE", "value": event["new_value"]})
        unit = event.get("unit")
        if isinstance(unit, str) and unit.startswith(GROUP_PREFIX):
            parameters.append({"name": "GROUP_EMAIL", "value": f"{group_id(unit)}@{domain}"})
        elif isinstance(unit, str) and unit in units:
            parameters.append({"name": "ORG_UNIT_NAME", "value": org_unit_name(sections, unit)})
        if event.get("application") is not None:
            parameters.append({"name": "APPLICATION_NAME", "value": event["application"]})
        rows.append({
            "id": {"time": event["time"], "applicationName": "admin", "customerId": customer,
                   "uniqueQualifier": f"ev-{number + 1}"},
            "actor": {"email": f"p1@{domain}"}, "events": [{"name": event["event"], "parameters": parameters}],
        })
    payload: dict[str, Any] = {"value": rows}
    for key in ("window_start", "window_end"):
        if key in section and section[key] is not None:
            payload[key] = section[key]
    return {"google_setting_events": {"settingEvents": payload}}


REGISTRY.register("gws", "gws_setting_events", build_events, order=10)
