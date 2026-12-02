from __future__ import annotations

import os

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from .features import response_enabled
from .mcp_paths import confine_handler

Handler = Callable[..., dict[str, Any]]


@dataclass(frozen=True)
class McpToolEntry:
    """One MCP tool.

    ``path_args`` name filesystem arguments that are confined to the MCP root (``mcp_paths``);
    ``resource_args`` name inputs whose default is a shipped read-only file and which are confined
    when the caller supplies another value; ``name_args`` name tenant and run names, which become
    part of a run directory name and must not contain a path separator or ``..``. No tool takes a bearer token,
    client secret or auth context: the Microsoft 365 tools take the reader app's client ID, its certificate
    thumbprint and confined paths to its certificate key and password file (``certificate_path``,
    ``certificate_password_file``), and the Google tools take confined paths to credential files
    (``service_account_key``, ``oauth_client``, ``token_cache``), never secret values.
    """

    name: str
    description: str
    read_only_hint: bool
    path_args: tuple[str, ...] = ()
    reaches_out: bool = False
    resource_args: tuple[str, ...] = ()
    name_args: tuple[str, ...] = ()

    @property
    def annotations(self) -> dict[str, bool]:
        return {"readOnlyHint": self.read_only_hint}

    def spec(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "readOnlyHint": self.read_only_hint,
            "pathArguments": [*self.path_args, *self.resource_args],
            "nameArguments": list(self.name_args),
        }


TOOL_REGISTRY: tuple[McpToolEntry, ...] = (
    McpToolEntry(
        name="auditex_list_collectors",
        description="List Microsoft 365 or Google Workspace collector IDs, required permissions, and query plans.",
        read_only_hint=True,
        resource_args=("config_path",),
    ),
    McpToolEntry(
        name="auditex_list_adapters",
        description="List configured adapters and their dependency requirements.",
        read_only_hint=True,
    ),
    McpToolEntry(
        name="auditex_list_response_actions",
        description="List guarded response actions exposed by the response plane.",
        read_only_hint=True,
    ),
    McpToolEntry(
        name="auditex_list_profiles",
        description="List built-in audit profiles (collector selections for the reader app).",
        read_only_hint=True,
    ),
    McpToolEntry(
        name="auditex_setup_guide",
        description="Build provider setup scopes, roles, admin steps, and verification commands before tenant access; Microsoft 365 uses the reader app with a certificate.",
        read_only_hint=True,
        name_args=("tenant_name",),
    ),
    McpToolEntry(
        name="auditex_contract_schema_manifest",
        description="List versioned output contract schemas shipped with this Auditex build.",
        read_only_hint=True,
        resource_args=("schema_dir",),
    ),
    McpToolEntry(
        name="auditex_run_offline_validation",
        description="Run the offline sample audit to validate local packaging without tenant access.",
        read_only_hint=False,
        path_args=("out_dir",),
        resource_args=("sample_path",),
        name_args=("tenant_name",),
    ),
    McpToolEntry(
        name="auditex_run_certificate_audit",
        description="Run a Microsoft 365 audit as the reader app with its certificate and return the command output. Takes the client ID (else AZURE_CLIENT_ID), the certificate key file and thumbprint; the key password only by environment variable name or file, never a secret value.",
        read_only_hint=False,
        path_args=("out_dir", "certificate_path", "certificate_password_file"),
        name_args=("tenant_name",),
    ),
    McpToolEntry(
        name="auditex_google_doctor",
        reaches_out=True,
        description="Check Google Workspace audit dependencies and target auth configuration.",
        read_only_hint=True,
        path_args=("service_account_key", "oauth_client", "token_cache"),
    ),
    McpToolEntry(
        name="auditex_google_probe",
        description="Run a low-volume Google Workspace capability probe and return command output.",
        read_only_hint=False,
        path_args=("out_dir", "service_account_key", "oauth_client", "token_cache"),
        name_args=("tenant_name",),
    ),
    McpToolEntry(
        name="auditex_run_google_workspace_audit",
        description="Run the Google Workspace audit path with domain delegation or OAuth.",
        read_only_hint=False,
        path_args=("out_dir", "service_account_key", "oauth_client", "token_cache"),
        name_args=("tenant_name", "run_name"),
    ),
    McpToolEntry(
        name="auditex_summarize_run",
        description="Read a completed run directory and return summary, manifest, and diagnostics paths.",
        read_only_hint=True,
        path_args=("run_dir",),
    ),
    McpToolEntry(
        name="auditex_diff_runs",
        description="Compare normalized snapshots between two completed run directories.",
        read_only_hint=True,
        path_args=("run_a", "run_b"),
    ),
    McpToolEntry(
        name="auditex_compare_runs",
        description="Compare multiple completed runs with same-tenant gating and timeline output.",
        read_only_hint=True,
        path_args=("run_dirs",),
    ),
    McpToolEntry(
        name="auditex_normalize_external_assessment",
        description="Normalize a local Maester, ScubaGear, or Monkey365 JSON export in memory, retaining source hashes and evidence pointers.",
        read_only_hint=True,
        path_args=("input_path",),
    ),
    McpToolEntry(
        name="auditex_compare_external_assessments",
        description="Review exact shared control outcomes across local normalized assessments and an optional completed Microsoft 365 bundle, with strict tenant-ID gating.",
        read_only_hint=True,
        path_args=("assessment_paths", "run_dir"),
    ),
    McpToolEntry(
        name="auditex_probe_live",
        description="Run a live capability probe as the reader app with its certificate and emit capability/toolchain/blocker artifacts. Takes the client ID (else AZURE_CLIENT_ID), the certificate key file and thumbprint, never a secret value.",
        read_only_hint=False,
        path_args=("out_dir", "certificate_path", "certificate_password_file"),
        name_args=("tenant_name",),
    ),
    McpToolEntry(
        name="auditex_probe_summarize",
        description="Read a completed probe run and return capability, toolchain, and blocker artifact paths.",
        read_only_hint=True,
        path_args=("run_dir",),
    ),
    McpToolEntry(
        name="auditex_list_blockers",
        description="Read blocker artifacts from a completed audit or probe run.",
        read_only_hint=True,
        path_args=("run_dir",),
    ),
    McpToolEntry(
        name="auditex_report_preview",
        description="Build an in-memory report preview for a completed run without writing files.",
        read_only_hint=True,
        path_args=("run_dir",),
    ),
    McpToolEntry(
        name="auditex_report_analyze",
        description="Analyze a completed run into auditor score, attack paths, dry-run control simulator, and QA without tenant access.",
        read_only_hint=True,
        path_args=("run_dir",),
    ),
    McpToolEntry(
        name="auditex_local_answer",
        description="Read a completed Microsoft 365 or Google Workspace run's local answer (written by auditex explain or auditex run --explain), re-checked against the run's rule assessment: what is wrong, worst first, then what is right, and how many items used the fixed text. Runs no model and writes nothing.",
        read_only_hint=True,
        path_args=("run_dir",),
    ),
    McpToolEntry(
        name="auditex_api_inventory",
        description="Read the enterprise API call inventory from a completed run bundle.",
        read_only_hint=True,
        path_args=("run_dir",),
    ),
    McpToolEntry(
        name="auditex_permissions_ledger",
        description="Read required, observed, and missing permissions from a completed run bundle.",
        read_only_hint=True,
        path_args=("run_dir",),
    ),
    McpToolEntry(
        name="auditex_proof_table",
        description="Read finding-to-evidence proof rows from a completed run bundle.",
        read_only_hint=True,
        path_args=("run_dir",),
    ),
    McpToolEntry(
        name="auditex_enterprise_handoff",
        description="Read the enterprise customer handoff index for a completed run bundle.",
        read_only_hint=True,
        path_args=("run_dir",),
    ),
    McpToolEntry(
        name="auditex_verify_customer_pack",
        description="Verify a customer handoff pack manifest, required files, and SHA-256 checksums.",
        read_only_hint=True,
        path_args=("pack_dir",),
    ),
    McpToolEntry(
        name="auditex_export_list",
        description="List available report exporters.",
        read_only_hint=True,
    ),
    McpToolEntry(
        name="auditex_notify_preview",
        description="Build the dry-run notification payload for a completed run.",
        read_only_hint=True,
        path_args=("run_dir",),
    ),
    McpToolEntry(
        name="auditex_rules_inventory",
        description="List built-in rule inventory rows with optional routing filters.",
        read_only_hint=True,
    ),
    McpToolEntry(
        name="auditex_run_response_action",
        description="Run a guarded response action in a separate response bundle.",
        read_only_hint=False,
        path_args=("out_dir",),
        name_args=("tenant_name", "run_name"),
    ),
)


ACTIVE_TOOLS_ENV = "AUDITEX_MCP_ENABLE_ACTIVE_TOOLS"
RESPONSE_TOOLS = frozenset({"auditex_list_response_actions", "auditex_run_response_action"})


def iter_tool_specs(*, include_response: bool | None = None, include_active: bool | None = None) -> tuple[dict[str, Any], ...]:
    response = response_enabled() if include_response is None else include_response
    active = (str(os.environ.get(ACTIVE_TOOLS_ENV, "")).strip().lower() in {"1", "true", "yes", "on"}
              if include_active is None else include_active)
    return tuple(entry.spec() for entry in TOOL_REGISTRY
                 if (response if entry.name in RESPONSE_TOOLS
                     else active or (entry.read_only_hint and not entry.reaches_out)))


def register_fastmcp_tools(server: Any, handlers: Mapping[str, Handler], *, include_active: bool | None = None) -> None:
    enabled_names = {item["name"] for item in iter_tool_specs(include_active=include_active)}
    for entry in TOOL_REGISTRY:
        if entry.name not in enabled_names or entry.name not in handlers:
            continue
        handler = handlers[entry.name]
        handler.__name__ = entry.name
        _tool_decorator(server, entry)(confine_handler(entry, handler))


def _tool_decorator(server: Any, entry: McpToolEntry) -> Callable[[Handler], Handler]:
    metadata = {
        "name": entry.name,
        "description": entry.description,
        "annotations": entry.annotations,
    }
    try:
        return server.tool(**metadata)
    except TypeError:
        return server.tool()
