"""The tenant state that a conditional divergence entry is about, checked on one generated tenant.

``holds`` answers whether that state exists in the tenant model (Google Workspace) or in the rendered ScubaGear export
(Microsoft 365), so that a difference with any other cause stays open. ``compare.CONDITIONS`` lists the names and the
``conditions`` block of the divergence map describes them.
"""
from __future__ import annotations

from typing import Any

from azure_tenant_audit.tenant_identity import canonical_tenant_uuid
from azure_tenant_audit.value_rules.gws.catalogue import row_for
from azure_tenant_audit.value_rules.gws.reduce import (
    OFF,
    ON,
    Unusable,
    effective_units,
    lineage,
    service_on,
)
from azure_tenant_audit.value_rules.lookups import visible


def _inherited_under_off_top_unit(policy_id: str, sections: dict[str, Any]) -> bool:
    """The service is off at the top unit, and a unit with the service on takes a field the rule reads from there."""
    params = row_for(policy_id)["params"]
    service = params.get("service")
    if service is None:
        return False
    reads = [params] if "section" in params else [*params["checks"], *([params["mode"]] if "mode" in params else [])]
    fields = {(item["section"], tuple(item.get("fields") or [item["field"]])) for item in reads}
    try:
        units = effective_units(sections, [f"{service}_service_status", *(section for section, _ in fields)])
    except Unusable:
        return False
    if not units.inherits or service_on(units, units.top, service) != OFF:
        return False

    def own(unit: str, section: str, names: tuple[str, ...]) -> bool:
        return any((section, name) in units.explicit.get(unit, ()) for name in names)

    return any(not any(own(source, section, names) for source in lineage(units, unit)[:-1])
               for unit in units.values if unit != units.top and service_on(units, unit, service) == ON
               for section, names in fields)


def _consent_settings_group_without_name(export: dict[str, Any]) -> bool:
    groups = export.get("directory_settings")
    return isinstance(groups, list) and any(
        isinstance(group, dict) and "DisplayName" not in group and isinstance(group.get("Values"), list)
        and any(isinstance(item, dict) and item.get("Name") == "EnableAdminConsentRequests" for item in group["Values"])
        for group in groups)


def _tenant_id_not_canonical(export: dict[str, Any]) -> bool:
    canonical = canonical_tenant_uuid(export.get("tenant_id"))
    return canonical is not None and canonical != export["tenant_id"]


def _subject_prefix_without_visible_text(export: dict[str, Any]) -> bool:
    rules = export.get("transport_rule")
    return isinstance(rules, list) and any(
        isinstance(rule, dict) and (rule.get("State"), rule.get("Mode"), rule.get("FromScope")) == ("Enabled", "Enforce", "NotInOrganization")
        and isinstance(rule.get("PrependSubject"), str) and rule["PrependSubject"] and not visible(rule["PrependSubject"])
        for rule in rules)


def holds(condition: str, policy_id: str, sections: dict[str, Any], export: dict[str, Any] | None) -> bool:
    if condition in ("clocks_differ", "break_glass_accounts_configured"):
        return False  # a sweep pins both sides to one instant and gives ScubaGoggles no break-glass account
    if condition == "inherited_under_off_top_unit":
        return _inherited_under_off_top_unit(policy_id, sections)
    if export is None:
        return False
    if condition == "null_power_bi_denial_reason":
        return export.get("powerbi_access_denied_reason", "") is None
    if condition == "tenant_id_not_canonical":
        return _tenant_id_not_canonical(export)
    if condition == "consent_settings_group_without_name":
        return _consent_settings_group_without_name(export)
    if condition == "subject_prefix_without_visible_text":
        return _subject_prefix_without_visible_text(export)
    raise ValueError(f"unknown divergence condition {condition!r}")
