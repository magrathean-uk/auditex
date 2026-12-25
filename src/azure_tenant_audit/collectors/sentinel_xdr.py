"""Capability-gated collector for Microsoft Sentinel / unified XDR via Graph."""
from __future__ import annotations

from typing import Any

from ..data_minimisation import minimise_security_alerts, minimising_chunk_writer
from ._capability_gated import build_collector_result, run_capability_gated_endpoints
from .base import INCIDENTS_PAGE_SIZE, Collector, context_limit, run_graph_endpoints

INCIDENTS_ENDPOINT = "/security/incidents"
ALERTS_ENDPOINT = "/security/alerts_v2"


class SentinelXdrCollector(Collector):
    name = "sentinel_xdr"
    # Reads incidents and alerts created between ``--since`` and ``--until``, as ``defender`` does.
    time_windowed = True
    description = (
        "Microsoft Sentinel / unified XDR posture via Graph: incidents and alerts. "
        "Sentinel appears there only when it is onboarded to the Defender portal. "
        "Capability-gated; returns structured diagnostics when the service is not licensed."
    )
    required_permissions = [
        "SecurityIncident.Read.All",
        "SecurityAlert.Read.All",
    ]

    def run(self, context: dict[str, Any]) -> Any:
        client = context.get("client")
        if client is None:
            payload, coverage = run_capability_gated_endpoints(
                self.name,
                None,
                [("xdrIncidents", INCIDENTS_ENDPOINT), ("xdrAlerts", ALERTS_ENDPOINT)],
                log_event=context.get("audit_logger"),
                skip_reason="no Graph client; Sentinel/XDR likely not provisioned",
            )
        else:
            clauses = [
                f"createdDateTime {operator} {bound}"
                for operator, bound in (("ge", context.get("since")), ("le", context.get("until")))
                if bound
            ]
            query_params = {"$filter": " and ".join(clauses)} if clauses else {}
            payload, coverage = run_graph_endpoints(
                self.name,
                client,
                {
                    "xdrIncidents": {"endpoint": INCIDENTS_ENDPOINT, "params": query_params, "max_top": INCIDENTS_PAGE_SIZE},
                    "xdrAlerts": {"endpoint": ALERTS_ENDPOINT, "params": query_params},
                },
                top=context_limit(context),
                page_size=context.get("page_size"),
                chunk_writer=minimising_chunk_writer(context.get("chunk_writer"), "xdrAlerts", minimise_security_alerts),
                log_event=context.get("audit_logger"),
            )
            payload["xdrAlerts"] = minimise_security_alerts(payload["xdrAlerts"])
            for section in payload.values():
                section.setdefault("value", [])
        return build_collector_result(
            self,
            payload,
            coverage,
            partial_message="Sentinel/XDR collection partial; check capability matrix",
        )
