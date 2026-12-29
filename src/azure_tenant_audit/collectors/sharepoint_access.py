from __future__ import annotations

from typing import Any

from ..collection_gaps import SECTION_SCOPED
from ..graph import GraphClient
from .base import Collector, CollectorResult, run_graph_endpoints

SITE_PERMISSIONS_APP_ONLY_REASON = "site_permissions_app_only_not_read"
SITE_PERMISSIONS_APP_ONLY_TEXT = (
    "not collected: /sites/{id}/permissions in app-only runs lists app grants, not user sharing, "
    "and needs the write-capable Sites.FullControl.All"
)


class SharePointAccessCollector(Collector):
    name = "sharepoint_access"
    description = "SharePoint and OneDrive sharing posture and site inventory."
    required_permissions = [
        "Sites.Read.All",
        "SharePointTenantSettings.Read.All",
    ]

    def run(self, context: dict[str, Any]) -> CollectorResult:
        client: GraphClient = context["client"]
        payload, coverage = run_graph_endpoints(
            self.name,
            client,
            {
                "sharePointSettings": {
                    "endpoint": "/admin/sharepoint/settings",
                    "page": False,
                    "validate_object": True,
                    "params": {},
                },
                "sites": {
                    "endpoint": "/sites",
                    "params": {
                        "$select": "id,name,displayName,webUrl,createdDateTime",
                    },
                },
            },
            top=context.get("top"),
            page_size=context.get("page_size"),
            chunk_writer=context.get("chunk_writer"),
            log_event=context.get("audit_logger"),
        )
        # Every run signs in as the reader app, so the site permissions are never read. The empty section and the skip row
        # say so; the normaliser still reads the section of a bundle from a version that filled it.
        coverage.append(
            {
                "collector": self.name,
                "type": "graph",
                "name": "sitePermissions",
                "endpoint": "/sites/{id}/permissions",
                "status": "skipped",
                "item_count": 0,
                "duration_ms": 0.0,
                "reason": SITE_PERMISSIONS_APP_ONLY_REASON,
                SECTION_SCOPED: True,
                "error_class": None,
                "error": SITE_PERMISSIONS_APP_ONLY_TEXT,
            }
        )
        payload["sitePermissionsBySite"] = {"value": []}
        total = sum(item.get("item_count", 0) for item in coverage)
        partial = any(item.get("status") not in {"ok", "skipped"} for item in coverage)
        return CollectorResult(
            name=self.name,
            status="partial" if partial else "ok",
            payload=payload,
            item_count=total,
            message="SharePoint access collector partially completed" if partial else "",
            coverage=coverage,
        )
