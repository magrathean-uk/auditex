"""Breach sweep wiring: --breach-window-days reaches the audit read, and the catalogue is the one activity list."""
from __future__ import annotations

from datetime import UTC, datetime, timedelta

from azure_tenant_audit import breach, cli
from azure_tenant_audit.collectors import security
from azure_tenant_audit.collectors.security import SecurityCollector
from azure_tenant_audit.findings import build_findings
from azure_tenant_audit.graph import GraphError
from azure_tenant_audit.normalize import build_normalized_snapshot


class _Client:
    def get_all(self, path, params=None):  # noqa: ANN001, ANN202
        if path == "/subscribedSkus":
            raise GraphError("Forbidden", status=403)
        return []


def test_window_flag_lands_in_the_security_collector_context() -> None:
    extra = cli._collector_extra("security", {}, None, None, breach_window_days=7)
    # No licence read: the collector gets no retention and labels its 7 days a default, never a licence fact.
    assert extra == {"breach_window_days": 7, "entra_retention_days": None}
    assert cli._collector_extra("security", {}, None, None)["breach_window_days"] == breach.DEFAULT_WINDOW_DAYS
    assert cli._collector_extra("identity", {}, None, None, breach_window_days=7) == {}
    section = SecurityCollector().run({"client": _Client(), "audit_logger": None, **extra}).payload["breachAudits"]
    start = datetime.fromisoformat(section["window_start"].replace("Z", "+00:00"))
    assert timedelta(days=6, hours=23) < datetime.now(UTC) - start < timedelta(days=7, hours=1)


def test_audit_activities_come_from_the_catalogue_only() -> None:
    signals = {signal["id"]: signal for signal in breach.catalogue("m365")}
    domains = (
        "Add unverified domain", "Add verified domain", "Verify domain",
        "Set domain authentication", "Set federation settings on domain",
    )
    credentials = (
        "Update application", "Update service principal", "Update application - Certificates and secrets management",
        "Update application \u2013 Certificates and secrets management ", "Add service principal credentials",
    )
    consent = ("Consent to application",)
    ca = ("Update conditional access policy",)
    partners = ("Add partner to company",)
    sync = ("Add a partner to cross-tenant access setting",)
    assert tuple(signals["m365.domain_federation"]["parameters"]["audit_activities"]) == domains
    assert tuple(signals["m365.partner_relationship"]["parameters"]["audit_activities"]) == partners
    assert tuple(signals["m365.app_credential"]["parameters"]["audit_activities"]) == credentials
    assert tuple(signals["m365.consent_grant"]["parameters"]["audit_activities"]) == consent
    assert tuple(signals["m365.ca_exclusion"]["parameters"]["audit_activities"]) == ca
    assert tuple(signals["m365.cross_tenant_sync"]["parameters"]["audit_activities"]) == sync
    assert breach.audit_activities("m365") == security.BREACH_AUDIT_ACTIVITIES == credentials + consent + domains + ca + partners + sync


def test_breach_audit_events_is_a_known_section_and_an_empty_registry_is_silent() -> None:
    assert "breach_audit_events" in breach.KNOWN_SECTIONS["m365"]
    snapshot = build_normalized_snapshot(tenant_name="t", run_id="r", collector_payloads={})
    assert [f for f in build_findings([], normalized_snapshot=snapshot) if breach.is_breach_rule(f["rule_id"])] == []
