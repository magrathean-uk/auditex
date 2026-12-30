"""Breach sweep wiring: --breach-window-days reaches the audit read, and the catalogue is the one activity list."""
from __future__ import annotations

from datetime import UTC, datetime, timedelta

from azure_tenant_audit import breach, cli
from azure_tenant_audit.collectors.security import SecurityCollector
from azure_tenant_audit.graph import GraphError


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
