from __future__ import annotations

from typing import Any

from ._retired_cli import RetiredOperation, retired_cli_operations
from .base import Collector, CollectorResult


class PurviewCollector(Collector):
    """A named gap: only the CLI for Microsoft 365 read these policies and exports, and Auditex no longer runs it.

    Kept by name so an explicit selection and old bundles still resolve; it reads nothing.
    """

    name = "purview"
    description = (
        "Named gap: retention labels, retention policies, DLP policies and the audit log are not collected; "
        "each operation is recorded as skipped."
    )
    required_permissions = [
        "AuditLog.Read.All",
    ]
    operations = (
        RetiredOperation("purviewReadiness", "readiness", optional=True),
        RetiredOperation("retentionLabels", "policy"),
        RetiredOperation("retentionPolicies", "policy"),
        RetiredOperation("dlpPolicies", "policy"),
        RetiredOperation("auditLogJobs", "export", export=True),
        RetiredOperation("auditLogExports", "export", export=True),
    )

    def run(self, context: dict[str, Any]) -> CollectorResult:
        payload, coverage = retired_cli_operations(
            self.name,
            self.operations,
            plane=str(context.get("plane", "inventory")).lower(),
            checkpoint_state=context.get("operation_checkpoint_state"),
        )
        return CollectorResult(
            name=self.name,
            status="ok",
            payload=payload,
            item_count=sum(row["item_count"] for row in coverage),
            message="",
            coverage=coverage,
        )
