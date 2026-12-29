"""A7: every collector in the registry must be consumed by normalize, or
listed in the documented-exceptions set. This test fails the build if a new
collector is added without wiring it into normalize."""
from __future__ import annotations

from typing import Any

from azure_tenant_audit.collectors import REGISTRY
from azure_tenant_audit.normalize import build_normalized_snapshot

# Collectors that intentionally bypass normalize. Keep rationales beside the
# exceptions so they stay with the test that enforces the coverage rule.
_INTENTIONAL_EXCEPTIONS = {
    "teams",     # overlaps with groups (M365 groups + Team flag)
    # Opt-in rule evidence: scuba_adapters_powerplat reads tenantSettings and
    # accessState directly from the bundle; no flattened inventory section.
    "power_bi",
}


def _consumed_collectors() -> set[str]:
    """Record direct and indirect payload lookups during offline normalisation."""
    class Payloads(dict[str, dict[str, Any]]):
        def __init__(self) -> None:
            super().__init__((name, {}) for name in REGISTRY)
            self.consumed: set[str] = set()

        def get(self, name: str, default: Any = None) -> Any:
            self.consumed.add(name)
            return super().get(name, default)

        def __getitem__(self, name: str) -> dict[str, Any]:
            self.consumed.add(name)
            return super().__getitem__(name)

    payloads = Payloads()
    build_normalized_snapshot(tenant_name="test", run_id="local", collector_payloads=payloads)
    return payloads.consumed


def test_every_collector_is_consumed_by_normalize() -> None:
    missing = set(REGISTRY) - _INTENTIONAL_EXCEPTIONS - _consumed_collectors()
    assert not missing, (
        f"Collectors not consumed by normalize.py and not on the exceptions "
        f"list: {sorted(missing)}. Either add a section in normalize.py or "
        f"add the collector name to the exceptions set with a documented "
        f"rationale."
    )


def test_consumed_collectors_are_not_exempt() -> None:
    needless = _INTENTIONAL_EXCEPTIONS & _consumed_collectors()
    assert not needless, f"Remove collectors read by normalisation from the exceptions: {sorted(needless)}."


def test_intentional_exceptions_match_registry() -> None:
    """Prevent the exceptions set from drifting away from the registry — a
    rename would silently mask the coverage gap otherwise."""
    stale = _INTENTIONAL_EXCEPTIONS - set(REGISTRY)
    assert not stale, (
        f"Exceptions list references non-existent collectors {sorted(stale)}. "
        f"Update either REGISTRY or the exceptions set."
    )
