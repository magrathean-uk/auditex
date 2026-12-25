"""Capability-gated collector for Microsoft Defender for Cloud Apps (CASB) adjacent posture.

This collector reads one documented Graph surface: pending end-user app consent
requests. Microsoft Graph documents the risk score of apps found by Cloud Discovery
only in beta (``/security/dataDiscovery/cloudAppDiscovery``, with the permission
``CloudApp-Discovery.Read.All``), which is not read here. The former
``/security/cloudAppSecurityProfiles`` call returned nothing usable and is not in
the Graph reference.
"""
from __future__ import annotations

from typing import Any

from ._capability_gated import build_collector_result, run_capability_gated_endpoints
from .base import Collector


class DefenderCloudAppsCollector(Collector):
    name = "defender_cloud_apps"
    description = (
        "OAuth app consent request inventory via documented Graph endpoints. The app risk scores of "
        "Defender for Cloud Apps are not read (Microsoft Graph has them only in beta); review them in the "
        "Defender portal. Capability-gated."
    )
    required_permissions = [
        "ConsentRequest.Read.All",
    ]

    def run(self, context: dict[str, Any]) -> Any:
        payload, coverage = run_capability_gated_endpoints(
            self.name,
            context.get("client"),
            [
                ("appConsentRequests", "/identityGovernance/appConsent/appConsentRequests"),
            ],
            log_event=context.get("audit_logger"),
            skip_reason="no Graph client; app consent request inventory unavailable",
        )
        return build_collector_result(
            self,
            payload,
            coverage,
            partial_message="Defender for Cloud Apps collection partial; check capability matrix",
        )
