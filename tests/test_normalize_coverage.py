"""A7: every collector in the registry must be consumed by normalize, or
listed in the documented-exceptions set. This test fails the build if a new
collector is added without wiring it into normalize."""
from __future__ import annotations

import re
from pathlib import Path

from azure_tenant_audit.collectors import REGISTRY

_NORMALIZE_PATH = (
    Path(__file__).resolve().parent.parent
    / "src"
    / "azure_tenant_audit"
    / "normalize.py"
)


# Collectors that intentionally bypass normalize. Keep rationales beside the
# exceptions so they stay with the test that enforces the coverage rule.
_INTENTIONAL_EXCEPTIONS = {
    "teams",     # overlaps with groups (M365 groups + Team flag)
    # Opt-in rule evidence: scuba_adapters_powerplat reads tenantSettings and
    # accessState directly from the bundle; no flattened inventory section.
    "power_bi",
    # Opt-in rule evidence: scuba_projection reads sharepoint_admin's
    # tenantSettings directly into SPO_tenant; no flattened inventory section.
    "sharepoint_admin",
}


def _consumed_collectors() -> set[str]:
    source = _NORMALIZE_PATH.read_text(encoding="utf-8")
    return set(re.findall(r'collector_payloads\.get\("([a-z_]+)"', source))


def test_every_collector_is_consumed_by_normalize() -> None:
    """Walks the registry and confirms each collector name appears as a
    ``collector_payloads.get("<name>"...)`` call inside normalize.py."""
    consumed = _consumed_collectors()

    missing = []
    for name in REGISTRY:
        if name in _INTENTIONAL_EXCEPTIONS:
            continue
        if name not in consumed:
            missing.append(name)

    assert not missing, (
        f"Collectors not consumed by normalize.py and not on the exceptions "
        f"list: {sorted(missing)}. Either add a section in normalize.py or "
        f"add the collector name to the exceptions set with a documented "
        f"rationale."
    )


def test_consumed_collectors_are_not_exempt() -> None:
    """An exemption for a collector that normalize reads would hide the loss
    of that read."""
    needless = _INTENTIONAL_EXCEPTIONS & _consumed_collectors()
    assert not needless, (
        f"Collectors consumed by normalize.py are also exempt: "
        f"{sorted(needless)}. Remove them from the exceptions set."
    )


def test_intentional_exceptions_match_registry() -> None:
    """Prevent the exceptions set from drifting away from the registry — a
    rename would silently mask the coverage gap otherwise."""
    stale = _INTENTIONAL_EXCEPTIONS - set(REGISTRY)
    assert not stale, (
        f"Exceptions list references non-existent collectors {sorted(stale)}. "
        f"Update either REGISTRY or the exceptions set."
    )
