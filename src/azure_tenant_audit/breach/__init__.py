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

from ..resources import resolve_resource_path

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
        }
    ),
    "gws": frozenset(
        {
            "google_breach_events",
            "google_mailbox_settings",
            "google_oauth_grants",
            "google_role_assignments",
            "google_users",
        }
    ),
}

RuleFunction = Callable[..., list[dict[str, Any]]]
_REGISTRY: dict[str, list[RuleFunction]] = {provider: [] for provider in PROVIDERS}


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
        for key in ("rule_ids", "planned_rule_ids", "supporting_rule_ids"):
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


def audit_activities(provider: str = "m365") -> tuple[str, ...]:
    """Directory-audit activity names the breach-sweep read asks for: every signal's ``audit_activities`` parameter.

    The catalogue is the single list; the collector and the rules read the names from here, in catalogue order.
    """
    names: dict[str, None] = {}
    for signal in catalogue(provider):
        for name in (signal.get("parameters") or {}).get("audit_activities") or []:
            names[str(name)] = None
    return tuple(names)


def _load_rule_modules() -> None:
    """Import every rule module in this package so its ``register`` calls run (once, at the end of this module)."""
    import importlib
    import pkgutil

    for module in pkgutil.iter_modules(__path__):
        if not module.name.startswith("_"):
            importlib.import_module(f"{__name__}.{module.name}")


_load_rule_modules()
