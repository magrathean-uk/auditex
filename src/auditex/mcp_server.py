from __future__ import annotations

import argparse
import inspect
import json
import re
import sys
import unicodedata
from collections.abc import Callable
from functools import wraps
from os.path import relpath
from pathlib import Path
from typing import Any

from azure_tenant_audit.adapters import list_adapters as _list_adapters
from azure_tenant_audit.citations import build_citation_summary
from azure_tenant_audit.cli_guard import bind_run_or_not_found
from azure_tenant_audit.config import CollectorConfig
from azure_tenant_audit.contracts import contract_schema_manifest
from azure_tenant_audit.guarded_io import (
    current_context,
    guard_session,
    guarded_operation,
    open_pinned_binary,
)
from azure_tenant_audit.output_redaction import (
    PROFILE_SHAREABLE,
    RedactionContext,
    assert_snapshot_stable,
    context_for_runs,
    redact_payload,
    snapshot_run,
)
from azure_tenant_audit.profiles import PROFILES
from azure_tenant_audit.resources import path_exists, resolve_resource_path
from azure_tenant_audit.response import response_actions
from azure_tenant_audit.scope_catalog import (
    build_google_scope_catalog,
    build_m365_scope_catalog,
)
from azure_tenant_audit.secret_hygiene import build_argument_parser
from azure_tenant_audit.versioning import package_version_line

from .command_builders import (
    AuditRunCommandSpec,
    GoogleRunCommandSpec,
    ProbeCommandSpec,
    ResponseCommandSpec,
    build_audit_run_command,
    build_google_run_command,
)
from .command_builders import (
    build_probe_command as build_probe_tool_command,
)
from .command_builders import (
    build_response_command as build_response_tool_command,
)
from .command_runner import run_cli_command
from .features import response_disabled_message, response_enabled
from .mcp_paths import McpPathError, mcp_root
from .mcp_registry import build_mcp_server, iter_tool_specs, register_mcp_tools
from .mcp_text import (
    RESULT_BUDGET_BYTES,
    SERVER_INSTRUCTIONS,
    emitted_size,
    shape_result,
    shape_text,
)
from .rules import list_rule_inventory
from .run_bundle import RunBundle
from .setup_guide import build_setup_guide

SUPPORTED_PLANES = ("inventory", "full", "export")
SUPPORTED_PROBE_MODES = ("app", "response")

_SUMMARY_ARTIFACT_REASONS = {
    "run-manifest.json": "Run identity and bundle metadata.",
    "summary.json": "Top-level run summary.",
    "summary.md": "Human-readable summary for this run.",
    "diagnostics.json": "Collector diagnostics and runtime notes.",
    "capability-matrix.json": "Capability and permission probe results.",
    "toolchain-readiness.json": "Local toolchain readiness for this run.",
    "live-readiness.json": "Collector trust, blockers, and evidence gates.",
    "audit-plan.json": "Audit plan and collector execution truth.",
    "api-inventory.json": "Observed and declared API inventory for this run.",
    "data-handling.json": "Read-only and content-boundary assertions for this run.",
    "auth-context.json": "Saved auth context metadata used for this run.",
    "coverage.json": "Collector coverage ledger for this run.",
    "ai_context.json": "Context and artifact index for AI tools. It can hold tenant identifiers and personal data.",
    "validation.json": "Contract validation result for this run.",
    "blockers/blockers.json": "Recorded collector and runtime blockers for this run.",
    "findings/findings.json": "Normalized findings generated from bundle evidence.",
    "reports/report-pack.json": "Structured report pack and citation summary.",
    "reports/action-plan.json": "Recommended action plan derived from current findings.",
    "index/evidence.sqlite": "Local evidence index for bundle records and artifact lookup.",
}


def _with_static_citations(
    payload: dict[str, Any],
    citations: list[dict[str, Any]],
    *,
    evidence_missing: list[str] | None = None,
) -> dict[str, Any]:
    result = dict(payload)
    result["citations"] = citations
    result["citation_summary"] = build_citation_summary(citations)
    result["evidence_missing"] = list(evidence_missing or [])
    return result


def _relative_source(path: Path, run_path: Path) -> str:
    try:
        return str(path.relative_to(run_path))
    except ValueError:
        return str(path)


def _mcp_path_label(path: str) -> str:
    candidate = Path(path)
    if not candidate.is_absolute():
        return path
    try:
        return str(candidate.relative_to(mcp_root()))
    except ValueError:
        return candidate.name


def list_collectors(config_path: str = "configs/collector-definitions.json", provider: str = "m365") -> dict[str, Any]:
    if provider in {"google", "google_workspace"}:
        from .google_workspace.collectors import DEFAULT_ORDER, REGISTRY

        catalog = build_google_scope_catalog(registry=REGISTRY)
        collectors = [
            {
                "name": name,
                "description": getattr(collector, "description", ""),
                "enabled": True,
                "required_permissions": list(catalog.get(name, {}).get("required_permissions") or []),
                "minimum_role_hints": list(catalog.get(name, {}).get("minimum_role_hints") or []),
                "tool_requirements": list(catalog.get(name, {}).get("tool_requirements") or []),
                "query_plan": [],
                "command_collectors": [],
                "position": position,
            }
            for position, (name, collector) in enumerate(REGISTRY.items())
        ]
        return _with_static_citations(
            {
            "provider": "google",
            "collectors": collectors,
            "default_order": list(DEFAULT_ORDER),
            },
            [
                {"artifact_path": "src/auditex/google_workspace/collectors.py", "reason": "Google Workspace collector registry and required scopes."},
                {"artifact_path": "src/azure_tenant_audit/scope_catalog.py", "reason": "Shared scope catalog aggregation used to derive collector requirements."},
            ],
        )

    label = _mcp_path_label(config_path)
    path = Path(config_path)
    if not path_exists(path):
        # R024: the default names a shipped resource; an installed server or another working directory finds it there.
        path = resolve_resource_path(config_path)
    if not path_exists(path):
        return _with_static_citations(
            {"error": "collector definitions file not found", "path": label},
            [{"artifact_path": label, "reason": "Collector definition source requested by this MCP helper."}],
            evidence_missing=[label],
        )
    try:
        config = CollectorConfig.from_path(path)
    except Exception as exc:  # noqa: BLE001
        return _with_static_citations(
            {"error": str(exc).replace(str(path), label), "path": label},
            [{"artifact_path": label, "reason": "Collector definition source requested by this MCP helper."}],
        )
    from azure_tenant_audit.diagnostics import load_permission_hints

    catalog = build_m365_scope_catalog(
        collector_config=config,
        permission_hints=load_permission_hints(resolve_resource_path("configs/collector-permissions.json")),
    )

    collectors = [
        {
            "name": name,
            "description": definition.description,
            "enabled": definition.enabled,
            "required_permissions": list(catalog.get(name, {}).get("required_permissions") or definition.required_permissions),
            "minimum_role_hints": list(catalog.get(name, {}).get("minimum_role_hints") or []),
            "tool_requirements": list(catalog.get(name, {}).get("tool_requirements") or []),
            "query_plan": list(definition.query_plan),
            "command_collectors": list(definition.command_collectors or []),
            "position": position,
        }
        for position, (name, definition) in enumerate(config.collectors.items())
    ]
    return _with_static_citations(
        {
            "provider": "m365",
            "path": label,
            "collectors": collectors,
            "default_order": config.default_order,
        },
        [
            {"artifact_path": label, "reason": "Microsoft 365 collector definitions and query plans."},
            {"artifact_path": "configs/collector-permissions.json", "reason": "Permission hints and role guidance for Microsoft 365 collectors."},
            {"artifact_path": "src/azure_tenant_audit/scope_catalog.py", "reason": "Shared scope catalog aggregation used to derive collector requirements."},
        ],
    )


def list_adapters() -> dict[str, Any]:
    adapters = _list_adapters()
    return _with_static_citations(
        {
            "adapters": adapters,
            "count": len(adapters),
        },
        [{"artifact_path": "src/azure_tenant_audit/adapters/__init__.py", "reason": "Configured adapter registry and capability metadata."}],
    )


def list_profiles() -> dict[str, Any]:
    return _with_static_citations(
        {"profiles": [profile.__dict__ for profile in PROFILES.values()]},
        [{"artifact_path": "src/azure_tenant_audit/profiles.py", "reason": "Shipped auditor profile catalog and default collector presets."}],
    )


def list_response_actions() -> dict[str, Any]:
    citations = [
        {"artifact_path": "src/auditex/features.py", "reason": "Response-plane feature flag and disable message for this helper."},
        {"artifact_path": "src/azure_tenant_audit/response.py", "reason": "Shipped lab response-action catalog used for this helper."},
    ]
    if not response_enabled():
        return _with_static_citations(
            {"enabled": False, "error": "response_disabled", "message": response_disabled_message(), "actions": [], "count": 0},
            citations,
        )
    actions = response_actions()
    return _with_static_citations(
        {
            "enabled": True,
            "actions": actions,
            "count": len(actions),
        },
        citations,
    )


def tool_specs() -> list[dict[str, Any]]:
    return list(iter_tool_specs())


def setup_guide(
    *,
    provider: str,
    collector_preset: str = "",
    collectors: str = "",
    exclude: str = "",
    auth: str = "domain-delegation",
    tenant_name: str = "CLIENT",
    tenant_id: str = "<tenant-id-or-domain>",
    domain: str = "example.com",
    customer_id: str = "my_customer",
    subject: str = "admin@example.com",
    service_account_key: str = "/path/to/service-account.json",
    oauth_client: str = "/path/to/oauth-client.json",
    token_cache: str = "",
    auditor_profile: str = "global-reader",
    plane: str = "full",
) -> dict[str, Any]:
    payload = build_setup_guide(
        provider=provider,
        collector_preset=collector_preset or None,
        collectors=collectors or None,
        exclude=exclude or None,
        auth=auth,
        tenant_name=tenant_name,
        tenant_id=tenant_id,
        domain=domain,
        customer_id=customer_id,
        subject=subject,
        service_account_key=service_account_key,
        oauth_client=oauth_client,
        token_cache=token_cache or None,
        auditor_profile=auditor_profile,
        plane=plane,
    )
    citations = [
        {"artifact_path": "src/auditex/setup_guide.py", "reason": "Setup-guide rendering and provider setup logic."},
        {"artifact_path": "src/azure_tenant_audit/scope_catalog.py", "reason": "Shared scope catalog used to derive setup requirements."},
    ]
    normalized_provider = str(payload.get("provider") or provider).lower()
    if normalized_provider == "m365":
        citations.extend(
            [
                {"artifact_path": "configs/collector-definitions.json", "reason": "Microsoft 365 collector scope and query definitions."},
                {"artifact_path": "configs/collector-permissions.json", "reason": "Microsoft 365 permission hints and role guidance."},
            ]
        )
    else:
        citations.append({"artifact_path": "src/auditex/google_workspace/collectors.py", "reason": "Google Workspace collector registry and required scopes."})
    return _with_static_citations(payload, citations)


def contract_schema_inventory(schema_dir: str = "schemas") -> dict[str, Any]:
    payload = contract_schema_manifest(schema_dir=schema_dir)
    label = _mcp_path_label(schema_dir)
    payload["schema_dir"] = label
    path = Path(schema_dir)
    # A name the file system refuses to look up (over NAME_MAX) reads as absent, never raises (M18-T03c).
    resolved = path if path_exists(path) else resolve_resource_path(schema_dir)
    citations = [
        {"artifact_path": "src/azure_tenant_audit/contracts.py", "reason": "Contract schema manifest builder and bundle validation rules."},
        {"artifact_path": label, "reason": "Shipped schema directory requested by this MCP helper."},
    ]
    evidence_missing = [] if path_exists(resolved) else [label]
    return _with_static_citations(payload, citations, evidence_missing=evidence_missing)


def build_cli_command(
    *,
    tenant_name: str,
    out_dir: str,
    tenant_id: str | None = None,
    auditor_profile: str = "global-reader",
    plane: str = "inventory",
    client_id: str | None = None,
    certificate_path: str | None = None,
    certificate_thumbprint: str | None = None,
    certificate_password_env: str | None = None,
    certificate_password_file: str | None = None,
    collectors: str | list[str] | None = None,
    collector_preset: str | None = None,
    since: str | None = None,
    until: str | None = None,
    offline: bool = False,
    sample_path: str = "examples/sample_audit_bundle/sample_result.json",
) -> list[str]:
    """Audit command for the MCP tools: the reader app's certificate options, never a secret, token or auth context."""
    return build_audit_run_command(
        AuditRunCommandSpec(
            tenant_name=tenant_name,
            out_dir=out_dir,
            tenant_id=tenant_id,
            auditor_profile=auditor_profile,
            plane=plane,
            client_id=client_id,
            certificate_path=certificate_path,
            certificate_thumbprint=certificate_thumbprint,
            certificate_password_env=certificate_password_env,
            certificate_password_file=certificate_password_file,
            collectors=collectors,
            collector_preset=collector_preset,
            since=since,
            until=until,
            offline=offline,
            sample_path=sample_path,
            python_executable=sys.executable,
        )
    )


def build_google_command(
    *,
    tenant_name: str = "google-workspace",
    out_dir: str = "outputs/google",
    google_command: str = "run",
    auth: str = "domain-delegation",
    domain: str = "",
    customer_id: str = "",
    subject: str = "",
    service_account_key: str = "",
    oauth_client: str = "",
    token_cache: str = "",
    collector_preset: str = "core-security",
    collectors: str | list[str] | None = None,
    exclude: str | list[str] | None = None,
    top: int | None = None,
    page_size: int | None = None,
    since: str = "",
    until: str = "",
    run_name: str = "",
    offline: bool = False,
    sample_path: str = "examples/google_workspace_sample.json",
    json_output: bool = False,
) -> list[str]:
    return build_google_run_command(
        GoogleRunCommandSpec(
            tenant_name=tenant_name,
            out_dir=out_dir,
            google_command=google_command,
            auth=auth,
            domain=domain or None,
            customer_id=customer_id or None,
            subject=subject or None,
            service_account_key=service_account_key or None,
            oauth_client=oauth_client or None,
            token_cache=token_cache or None,
            collector_preset=collector_preset or None,
            collectors=collectors,
            exclude=exclude,
            top=top,
            page_size=page_size,
            since=since or None,
            until=until or None,
            run_name=run_name or None,
            offline=offline,
            sample_path=sample_path,
            json_output=json_output,
            python_executable=sys.executable,
        )
    )


def build_probe_command(
    *,
    tenant_name: str,
    out_dir: str,
    tenant_id: str | None = None,
    auditor_profile: str = "global-reader",
    surface: str = "all",
    collector_preset: str | None = None,
    since: str | None = None,
    until: str | None = None,
    allow_lab_response: bool = False,
    client_id: str | None = None,
    certificate_path: str | None = None,
    certificate_thumbprint: str | None = None,
    certificate_password_env: str | None = None,
    certificate_password_file: str | None = None,
) -> list[str]:
    """Probe command for the MCP tools: the reader app with its certificate, never a secret, token or auth context."""
    return build_probe_tool_command(
        ProbeCommandSpec(
            tenant_name=tenant_name,
            out_dir=out_dir,
            tenant_id=tenant_id,
            auditor_profile=auditor_profile,
            mode="app",
            surface=surface,
            collector_preset=collector_preset,
            since=since,
            until=until,
            allow_lab_response=allow_lab_response,
            client_id=client_id,
            certificate_path=certificate_path,
            certificate_thumbprint=certificate_thumbprint,
            certificate_password_env=certificate_password_env,
            certificate_password_file=certificate_password_file,
            python_executable=sys.executable,
        )
    )


def build_response_command(
    *,
    tenant_name: str,
    out_dir: str,
    action: str,
    tenant_id: str | None = None,
    auditor_profile: str = "exchange-reader",
    target: str | None = None,
    intent: str = "",
    since: str | None = None,
    until: str | None = None,
    run_name: str | None = None,
    execute: bool = False,
    allow_write: bool = False,
    allow_lab_response: bool = False,
    adapter_override: str | None = None,
    command_override: str | None = None,
    allow_adapter_override: bool = False,
    allow_command_override: bool = False,
) -> list[str]:
    if not response_enabled():
        raise ValueError(response_disabled_message())
    return build_response_tool_command(
        ResponseCommandSpec(
            tenant_name=tenant_name,
            out_dir=out_dir,
            action=action,
            tenant_id=tenant_id,
            auditor_profile=auditor_profile,
            target=target,
            intent=intent,
            since=since,
            until=until,
            run_name=run_name,
            execute=execute,
            allow_write=allow_write,
            allow_lab_response=allow_lab_response,
            adapter_override=adapter_override,
            command_override=command_override,
            allow_adapter_override=allow_adapter_override,
            allow_command_override=allow_command_override,
            python_executable=sys.executable,
        ),
        supported_actions=response_actions(),
    )


# MCP clients cap a tool result at tens of kilobytes; a summary over this size drops its heaviest sections (R025).
SUMMARY_RESPONSE_BUDGET_BYTES = 48_000
# Sections a size-capped summary may drop, and the tool that returns each one in full (None: no tool does, and the
# entry names the bundle artifact to read locally instead).
_SUMMARY_DROPPABLE_SECTIONS: dict[str, str | None] = {
    "report_pack": None,
    "findings": "auditex_report_preview",
    "action_plan": "auditex_report_preview",
    "api_inventory": "auditex_api_inventory",
    "ai_context": None,
    "audit_plan": None,
    "coverage_ledger": None,
    "capability_matrix": None,
    "blockers": "auditex_list_blockers",
    "diagnostics": None,
    "validation": None,
    "data_handling": None,
    "live_readiness": None,
    "toolchain_readiness": None,
    "auth_context": None,
    "summary_md": None,
    "report_pack_citation_summary": None,
}

# The bundle artifact a dropped section with no MCP reader is read from locally.
_SUMMARY_LOCAL_ARTIFACTS = {
    "report_pack": "reports/report-pack.json",
    "ai_context": "ai_context.json",
    "audit_plan": "audit-plan.json",
    "coverage_ledger": "normalized/coverage_ledger.json",
    "capability_matrix": "capability-matrix.json",
    "diagnostics": "diagnostics.json",
    "validation": "validation.json",
    "data_handling": "data-handling.json",
    "live_readiness": "live-readiness.json",
    "toolchain_readiness": "toolchain-readiness.json",
    "auth_context": "auth-context.json",
    "summary_md": "summary.md",
    "report_pack_citation_summary": "reports/report-pack.json",
}


_MANIFEST_ARTIFACTS = "manifest.artifacts"


def _json_size(value: Any) -> int:
    return len(json.dumps(value, default=str))


def _cap_summary(result: dict[str, Any], budget: int = SUMMARY_RESPONSE_BUDGET_BYTES) -> dict[str, Any]:
    """Drop the largest droppable sections until the summary fits ``budget``; each is listed in ``omitted_sections``.

    Identity, the summary, validation status, coverage gaps, the scorecard and citations always stay. A section that
    is dropped keeps its path, its size and item count, and the tool or bundle artifact that holds it in full.
    """
    if _json_size(result) <= budget:
        return result
    capped = dict(result)
    sweep = capped.get("breach_sweep")
    if isinstance(sweep, dict) and _json_size(sweep) > _SWEEP_FULL_BYTES:
        # A real block is a few kilobytes; an oversized one is compacted first, so it never crowds out the run.
        capped["breach_sweep"] = _compact_breach_sweep(sweep)
    omitted = dict(capped.get("omitted_sections") or {})
    if _drop_whole_sections(capped, omitted, lambda: _json_size(capped) <= budget):
        return capped
    return _cap_kept_sections(capped, omitted, budget)


# What the audit says it cannot vouch for is read before anything else, so it stays when the evidence gates are dropped.
_READINESS_VERDICT = ("trust_level", "statement", "cannot_trust")
_READINESS_VERDICT_BYTES = 2_000


def _readiness_verdict(value: Any) -> dict[str, Any]:
    verdict = {name: value[name] for name in _READINESS_VERDICT if name in value} if isinstance(value, dict) else {}
    return verdict if _json_size(verdict) <= _READINESS_VERDICT_BYTES else {}


def _drop_whole_sections(capped: dict[str, Any], omitted: dict[str, Any], fits: Callable[[], bool]) -> bool:
    """Drop the droppable sections from ``capped``, largest first, until ``fits``; whether it does in the end."""
    sizes = sorted(
        ((_json_size(capped[key]), key) for key in _SUMMARY_DROPPABLE_SECTIONS if key in capped), reverse=True
    )
    manifest = capped.get("manifest")
    if isinstance(manifest, dict) and isinstance(manifest.get("artifacts"), list):
        # The manifest stays, but its artifact list grows with every raw page and chunk of a large run.
        sizes = sorted([*sizes, (_json_size(manifest["artifacts"]), _MANIFEST_ARTIFACTS)], reverse=True)
    for size, key in sizes:
        if key == _MANIFEST_ARTIFACTS:
            capped["manifest"] = {name: item for name, item in capped["manifest"].items() if name != "artifacts"}
            value: Any = manifest["artifacts"]
            entry: dict[str, Any] = {"bytes": size}
            path = capped.get("manifest_path")
        else:
            value = capped.pop(key)
            entry = {"bytes": size}
            if key == "live_readiness" and (verdict := _readiness_verdict(value)):
                capped[key] = verdict
                entry["fields_kept"] = list(verdict)
            reader = _SUMMARY_DROPPABLE_SECTIONS[key]
            if reader is not None:
                entry["read_with"] = reader
            elif key in _SUMMARY_LOCAL_ARTIFACTS:
                entry["artifact"] = _SUMMARY_LOCAL_ARTIFACTS[key]
            path = capped.get(f"{key}_path")
        if isinstance(value, list):
            entry["items"] = len(value)
        elif isinstance(value, dict) and isinstance(value.get("findings"), list):
            entry["findings"] = len(value["findings"])
        if isinstance(path, str) and path:
            entry["path"] = path
        omitted[key] = entry
        capped["omitted_sections"] = omitted
        capped["summary_truncated"] = True
        if fits():
            return True
    return False


# The later steps add the path references and host path labels to the summary; this leaves them room.
_SUMMARY_MARKING_BYTES = 1_000


def _fit_one_response(result: dict[str, Any]) -> dict[str, Any]:
    """The summary held to what one response carries (``mcp_text.emitted_size``, tenant text marked), so that the
    client reads it in one call.

    The droppable sections go first, then the nested fields of the manifest and the run metadata, then the fields of
    ``summary`` that also stand at the top of the answer. The rest of ``summary``, the coverage gaps, the scorecard,
    the citations and the breach sweep are never dropped for this: a run with more of them than one response carries
    is read page by page.
    """
    budget = RESULT_BUDGET_BYTES - _SUMMARY_MARKING_BYTES

    def size(summary: dict[str, Any]) -> int:
        plain = emitted_size(summary)  # marking reads every string, so it is measured only once the plain summary fits
        return plain if plain > budget else emitted_size(shape_result("auditex_summarize_run", summary))

    if size(result) <= budget:
        return result
    capped = dict(result)
    omitted: dict[str, Any] = {}
    capped["omitted_sections"] = omitted
    capped["summary_truncated"] = True
    if not _drop_whole_sections(capped, omitted, lambda: size(capped) <= budget):
        # A byte of compact JSON is two to three bytes of a response, which carries the result as text and as data.
        measure = _Measure(capped, budget, size=size, weight=3)
        private: set[str] = set()
        for keys in (("manifest", "metadata"), ("summary",)):
            nested = [
                (_json_size({name: item}), key, name)
                for key in keys if isinstance(capped.get(key), dict)
                for name, item in capped[key].items()
                if isinstance(item, (dict, list)) and item and (key != "summary" or _stands_beside(capped, name, item))
            ]
            if _drop_fields(capped, omitted, measure, nested, private):
                break
    return capped


def _stands_beside(capped: dict[str, Any], name: str, value: Any) -> bool:
    """Whether a field of ``summary`` also stands at the top of the answer. The scorecard's ``surfaces`` are the rows
    of ``surface_coverage`` with their score."""
    if name == "surface_coverage":
        return bool((capped.get("provider_scorecard") or {}).get("surfaces"))
    return capped.get(name) == value


# Field names a capped section lists as left out; the rest are only counted. A name longer than the limit is only
# counted too, so the record of what was left out stays small however long the names are (R025).
_OMITTED_FIELDS_LISTED = 20
_OMITTED_FIELD_NAME_CHARS = 64
# Keys the capped summary never drops: what the client needs to know the answer was cut and where to read the rest.
# ``breach_sweep`` is the small "already breached?" answer lifted out of the report pack, so it survives dropping the pack.
_SUMMARY_CORE_KEYS = frozenset(
    {"omitted_sections", "summary_truncated", "citations", "citation_summary", "evidence_missing", "breach_sweep"}
)
# Scalar fields that identify the run; a kept section loses every other field before these.
_SUMMARY_IDENTITY_FIELDS = frozenset(
    {"tenant_name", "tenant_id", "run_id", "created_utc", "platform", "mode", "overall_status", "status", "schema_version"}
)


def _record_omitted_field(capped: dict[str, Any], omitted: dict[str, Any], key: str, name: str, size: int) -> None:
    # One entry per section, so the record of what was left out stays small however many fields it lost.
    entry = omitted.setdefault(f"{key}.fields", _omitted_entry(capped, key, None, 0) | {"fields": [], "more_fields": 0})
    entry["bytes"] += size
    if len(entry["fields"]) < _OMITTED_FIELDS_LISTED and len(name) <= _OMITTED_FIELD_NAME_CHARS:
        entry["fields"].append(name)
    else:
        entry["more_fields"] += 1


class _Measure:
    """The summary's JSON size, kept as a running estimate as fields are dropped and re-measured exactly only when
    the estimate says it fits, so capping a wide section stays linear (R025)."""

    def __init__(
        self, capped: dict[str, Any], budget: int, *, size: Callable[[dict[str, Any]], int] | None = None, weight: int = 1,
    ) -> None:
        self.capped, self.budget, self.weight = capped, budget, weight
        self.size = size or _json_size
        self.estimate = self.size(capped)

    def fits(self) -> bool:
        if self.estimate > self.budget:
            return False
        self.estimate = self.size(self.capped)
        return self.estimate <= self.budget

    def dropped(self, size: int) -> None:
        self.estimate -= size * self.weight


def _drop_fields(
    capped: dict[str, Any], omitted: dict[str, Any], measure: _Measure, rows: list[tuple[int, str, str | None]],
    private: set[str],
) -> bool:
    """Drop ``rows`` largest first until the summary fits. A section losing a field is copied once, on its first
    loss (``private`` names the sections already copied), so the caller's payload is never changed and a wide
    section is not copied again for every field it loses."""
    for size, key, name in sorted(rows, key=lambda row: row[0], reverse=True):
        if measure.fits():
            return True
        if name is None:
            omitted[key] = _omitted_entry(capped, key, capped.pop(key), size)
        else:
            if key not in private:
                capped[key] = dict(capped[key])
                private.add(key)
            capped[key].pop(name)
            _record_omitted_field(capped, omitted, key, name, size)
        measure.dropped(size)
    return measure.fits()


def _drop_sections(capped: dict[str, Any], measure: _Measure, *, keep_identity: bool) -> bool:
    keys = [
        key for key in capped
        if key not in _SUMMARY_CORE_KEYS
        and not (keep_identity and isinstance(capped[key], dict) and _SUMMARY_IDENTITY_FIELDS & set(capped[key]))
    ]
    for key in sorted(keys, key=lambda item: _json_size(capped[item]), reverse=True):
        if measure.fits():
            return True
        value = capped.pop(key)
        size = _json_size(value)
        record = capped["omitted_sections"]
        if set(record) == {"sections"}:
            record["sections"] += 1
        else:
            record[key] = _omitted_entry(capped, key, value, size)
        measure.dropped(size)
    return measure.fits()


def _cap_kept_sections(capped: dict[str, Any], omitted: dict[str, Any], budget: int) -> dict[str, Any]:
    """Second stage of ``_cap_summary`` (R025): the kept sections alone are over ``budget`` (hundreds of coverage gaps
    repeated in the manifest, the summary and the run metadata). Drop their nested lists and mappings, largest first,
    then their other fields, keeping each section's identity (tenant, run id, status); then whole sections that carry
    no identity. Only if that is not enough are the omitted record and the citations trimmed and, last, the identity
    sections dropped. The result never exceeds ``budget``.
    """
    capped["omitted_sections"] = omitted
    capped["summary_truncated"] = True
    measure = _Measure(capped, budget)
    nested: list[tuple[int, str, str | None]] = []
    for key, value in capped.items():
        if key in _SUMMARY_CORE_KEYS:
            continue
        if isinstance(value, dict):
            nested.extend(
                # The pair's size, key included, so the running estimate does not over-count what is left.
                (_json_size({name: item}), key, name) for name, item in value.items() if isinstance(item, (dict, list)) and item
            )
        elif isinstance(value, list) and value:
            nested.append((_json_size({key: value}), key, None))
    private: set[str] = set()
    if _drop_fields(capped, omitted, measure, nested, private):
        return capped
    scalars = [
        (_json_size({name: item}), key, name)
        for key, value in capped.items()
        if key not in _SUMMARY_CORE_KEYS and isinstance(value, dict)
        for name, item in value.items()
        if name not in _SUMMARY_IDENTITY_FIELDS
    ]
    if _drop_fields(capped, omitted, measure, scalars, private) or _drop_sections(capped, measure, keep_identity=True):
        return capped
    # The run's identity outweighs the detail of the omitted record and the citations.
    _shrink_core(capped, budget)
    measure.estimate = _json_size(capped)
    if not _drop_sections(capped, measure, keep_identity=False):
        _shrink_core(capped, budget)
    return capped


def _shrink_core(capped: dict[str, Any], budget: int) -> dict[str, Any]:
    """Last resort: the kept core keys themselves are over ``budget``. Field lists become counts, then the omitted
    record becomes a count of sections, then the citations are emptied and counted, so the answer always fits."""
    omitted = capped.get("omitted_sections")
    if _json_size(capped) > budget and isinstance(omitted, dict):
        for entry in omitted.values():
            if isinstance(entry, dict) and isinstance(entry.get("fields"), list):
                entry["more_fields"] = int(entry.get("more_fields") or 0) + len(entry["fields"])
                entry["fields"] = []
    if _json_size(capped) > budget and isinstance(omitted, dict):
        capped["omitted_sections"] = {"sections": len(omitted)}
    for key in ("citations", "evidence_missing", "citation_summary"):
        if _json_size(capped) <= budget:
            break
        value = capped.get(key)
        if isinstance(value, list) and value:
            capped[key] = []
            capped[f"{key}_omitted"] = len(value)
            if key == "citations" and isinstance(capped.get("citation_summary"), dict) and capped["citation_summary"]:
                # The summary describes the citations returned, which are now none.
                capped["citation_summary"] = build_citation_summary([])
        elif isinstance(value, dict) and value:
            capped[key] = {}
            capped[f"{key}_omitted"] = len(value)
    sweep = capped.get("breach_sweep")
    if _json_size(capped) > budget and isinstance(sweep, dict):
        # Last of all: the sweep keeps each signal's answer and drops the finding ids behind it.
        capped["breach_sweep"] = _compact_breach_sweep(sweep)
    return capped


# The compact sweep is bounded whatever a saved block holds (a schema-valid block may carry any number of rows and
# strings of any length): at most this many signal rows, each text value at most this many JSON bytes, counts as
# small integers. A catalogue has 11 signals, so a real block loses nothing but its finding ids.
_SWEEP_MAX_SIGNALS = 16
_SWEEP_FULL_BYTES = 16_000
_SWEEP_TEXT_BYTES = 128
_SWEEP_STATUSES = ("found", "clear", "partial", "not_assessed")


def _sweep_text(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    text = value[:_SWEEP_TEXT_BYTES]
    while _json_size(text) > _SWEEP_TEXT_BYTES:  # escapes can make one character up to 12 bytes
        text = text[: len(text) * 3 // 4]
    return text


def _sweep_count(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and 0 <= value < 10**9 else None


def _compact_breach_sweep(sweep: dict[str, Any]) -> dict[str, Any]:
    """Each signal's id, status, reason and finding counts, bounded to a few kilobytes (R2 MCP cap)."""
    rows = [row for row in sweep.get("signals") or [] if isinstance(row, dict)] if isinstance(sweep.get("signals"), list) else []
    counts = sweep.get("counts") if isinstance(sweep.get("counts"), dict) else {}
    out: dict[str, Any] = {
        "window_days": _sweep_count(sweep.get("window_days")),
        "counts": {key: _sweep_count(counts.get(key)) for key in _SWEEP_STATUSES},
        "signals": [
            {
                "id": _sweep_text(row.get("id")),
                "status": _sweep_text(row.get("status")),
                "reason": _sweep_text(row.get("reason")),
                "finding_count": _sweep_count(row.get("finding_count")),
                # A clear row whose findings were waived says so.
                **({"accepted_finding_count": accepted}
                   if (accepted := _sweep_count(row.get("accepted_finding_count"))) else {}),
            }
            for row in rows[:_SWEEP_MAX_SIGNALS]
        ],
    }
    if len(rows) > _SWEEP_MAX_SIGNALS:
        out["skipped"] = len(rows) - _SWEEP_MAX_SIGNALS  # signal rows left out
    return out


def _omitted_entry(capped: dict[str, Any], key: str, value: Any, size: int) -> dict[str, Any]:
    entry: dict[str, Any] = {"bytes": size}
    if isinstance(value, list):
        entry["items"] = len(value)
    path = capped.get(f"{key}_path")
    if isinstance(path, str) and path:
        entry["path"] = path
    return entry


@guarded_operation
def summarize_run(run_dir: str) -> dict[str, Any]:
    """The run summary an MCP client receives: the shareable redaction over the complete payload (its citation
    summary re-derived), held to one response where dropping its heaviest sections allows that
    (``_fit_one_response``) and always to ``SUMMARY_RESPONSE_BUDGET_BYTES``. The operator's own terminal reads
    ``summarize_run_raw``."""
    current_context().bind_run(run_dir)
    before = snapshot_run(run_dir)
    result = redact_payload(summarize_run_raw(run_dir), run_dirs=[run_dir], profile=PROFILE_SHAREABLE)
    assert_snapshot_stable(run_dir, before)
    # Dropping keys after redaction cannot reveal anything the redaction removed.
    return _cap_summary(_fit_one_response(result))


def summarize_run_raw(run_dir: str) -> dict[str, Any]:
    """Operator-only: the whole run summary, unredacted (``auditex summarize`` and ``auditex probe summarize``)."""
    run = RunBundle(run_dir)
    bundle = run.read()
    citations: list[dict[str, Any]] = []
    evidence_missing: list[str] = []
    unreadable_artifacts: list[str] = []
    seen_paths: set[str] = set()
    for path_key, artifact_path, payload_key in (
        ("manifest_path", "run-manifest.json", "manifest"),
        ("summary_path", "summary.json", "summary"),
        ("summary_md_path", "summary.md", "summary_md"),
        ("diagnostics_path", "diagnostics.json", "diagnostics"),
        ("capability_matrix_path", "capability-matrix.json", "capability_matrix"),
        ("toolchain_readiness_path", "toolchain-readiness.json", "toolchain_readiness"),
        ("live_readiness_path", "live-readiness.json", "live_readiness"),
        ("audit_plan_path", "audit-plan.json", "audit_plan"),
        ("api_inventory_path", "api-inventory.json", "api_inventory"),
        ("data_handling_path", "data-handling.json", "data_handling"),
        ("auth_context_path", "auth-context.json", "auth_context"),
        ("coverage_ledger_path", "coverage.json", "coverage_ledger"),
        ("ai_context_path", "ai_context.json", "ai_context"),
        ("validation_path", "validation.json", "validation"),
        ("blockers_path", "blockers/blockers.json", "blockers"),
        ("findings_path", "findings/findings.json", "findings"),
        ("report_pack_path", "reports/report-pack.json", "report_pack"),
        ("action_plan_path", "reports/action-plan.json", "action_plan"),
        ("evidence_db_path", "index/evidence.sqlite", "evidence_db_path"),
    ):
        path_value = bundle.get(path_key)
        if isinstance(path_value, str) and artifact_path.endswith(".json"):
            if unreadable := run.unreadable(Path(path_value), dict, list):
                # The bundle reader gives a damaged file as an empty one, which would read as nothing recorded.
                bundle.pop(payload_key, None)
                unreadable_artifacts.append(unreadable)
                if payload_key == "validation":
                    bundle.pop("contract_validation", None)
                continue
        if payload_key not in bundle:
            continue
        if isinstance(path_value, str) and path_value and artifact_path not in seen_paths:
            citations.append({"artifact_path": artifact_path, "reason": _SUMMARY_ARTIFACT_REASONS[artifact_path]})
            seen_paths.add(artifact_path)
    for required_artifact in ("run-manifest.json", "summary.json"):
        if required_artifact not in seen_paths and required_artifact not in unreadable_artifacts:
            evidence_missing.append(required_artifact)
    if unreadable_artifacts:
        evidence_missing.extend(unreadable_artifacts)
        bundle["unreadable_artifacts"] = unreadable_artifacts
    bundle["citations"] = citations
    bundle["citation_summary"] = build_citation_summary(citations)
    report_pack = bundle.get("report_pack")
    if isinstance(report_pack, dict) and isinstance(report_pack.get("citation_summary"), dict):
        bundle["report_pack_citation_summary"] = dict(report_pack.get("citation_summary") or {})
    if isinstance(report_pack, dict) and isinstance(report_pack.get("breach_sweep"), dict):
        bundle["breach_sweep"] = dict(report_pack["breach_sweep"])
    bundle["evidence_missing"] = evidence_missing
    return bundle


def diff_run_directories(run_a: str, run_b: str, *, classic: bool = False) -> dict[str, Any]:
    """The gated two-run diff: the same tenant gate, bundle verification and reassessment check as compare (R054)."""
    from .compare import diff_two_runs

    return diff_two_runs(run_a, run_b, classic=classic)


def _settled_context(run_dirs: list[str]) -> RedactionContext:
    """The redaction context of ``run_dirs``, refused here, before any other reader opens the runs, when their
    evidence cannot all be read. The names are looked for once: the result is redacted with this context."""
    context = context_for_runs(run_dirs)
    redact_payload({}, run_dirs=run_dirs, context=context, profile=PROFILE_SHAREABLE)
    return context


def diff_runs(run_a: str, run_b: str, classic: bool = False) -> dict[str, Any]:
    # Discover normalised evidence before the diff reader visits it and retain both snapshots until after redaction.
    before = [(run_dir, snapshot_run(run_dir)) for run_dir in (run_a, run_b)]
    context = _settled_context([run_a, run_b])
    result = redact_payload(
        diff_run_directories(run_a, run_b, classic=classic), run_dirs=[run_a, run_b], context=context, profile=PROFILE_SHAREABLE
    )
    for run_dir, snapshot in before:
        assert_snapshot_stable(run_dir, snapshot)
    return result


def list_blockers(run_dir: str) -> dict[str, Any]:
    """The blockers an MCP client receives (shareable redaction); the operator's terminal reads ``list_blockers_raw``."""
    before = snapshot_run(run_dir)
    result = redact_payload(list_blockers_raw(run_dir), run_dirs=[run_dir], profile=PROFILE_SHAREABLE)
    assert_snapshot_stable(run_dir, before)
    return result


def list_blockers_raw(run_dir: str) -> dict[str, Any]:
    """Operator-only: the blockers, unredacted (``auditex blockers``)."""
    bundle = RunBundle(run_dir)
    path, blockers = bundle.blockers()
    unreadable = bundle.unreadable(path, list, dict)
    if unreadable:
        path = None
    none_recorded = not unreadable and bundle.has_no_blockers()
    citations = (
        [{"artifact_path": _relative_source(path, Path(run_dir)), "reason": "Recorded collector and runtime blockers for this run."}]
        if path is not None
        # The answer that there are none has its evidence too: the count in the manifest.
        else [{"artifact_path": "run-manifest.json", "reason": "The manifest records no blocker for this run."}] if none_recorded
        else []
    )
    result = {
        "run_dir": run_dir,
        "blockers_path": str(path or bundle.path(unreadable or "blockers/blockers.json")),
        "evidence_missing": path is None and not none_recorded,
        **({"unreadable_artifacts": [unreadable]} if unreadable else {}),
        "citations": citations,
        "citation_summary": build_citation_summary(citations),
    }
    if path is not None or none_recorded:
        result["blockers"] = blockers if path is not None else []
    return result


def compare_many_runs(run_dirs: list[str], allow_cross_tenant: bool = False, classic: bool = False) -> dict[str, Any]:
    from .compare import compare_runs

    before = [(run_dir, snapshot_run(run_dir)) for run_dir in run_dirs]
    context = _settled_context(run_dirs)
    result = redact_payload(
        compare_runs(run_dirs, allow_cross_tenant=allow_cross_tenant, classic=classic), run_dirs=run_dirs,
        context=context, profile=PROFILE_SHAREABLE,
    )
    for run_dir, snapshot in before:
        assert_snapshot_stable(run_dir, snapshot)
    return result


def normalize_external_assessment(source: str, input_path: str, tenant_id: str | None = None) -> dict[str, Any]:
    from .external_assessments import import_assessment

    assessment = import_assessment(source, input_path, tenant_id=tenant_id)
    if "checks" not in assessment:
        return redact_payload(assessment, profile=PROFILE_SHAREABLE)
    checks = assessment["checks"]
    passed = sum(check["status"] == "pass" for check in checks)
    failed = sum(check["status"] == "fail" for check in checks)
    counts = {"checks": len(checks), "pass": passed, "fail": failed, "other": len(checks) - passed - failed}
    return redact_payload({"counts": counts, **assessment}, profile=PROFILE_SHAREABLE)


def compare_external_assessment_files(
    assessment_paths: list[str], expected_tenant_id: str | None = None, run_dir: str | None = None,
) -> dict[str, Any]:
    from .assessment_review import compare_external_assessments
    from .external_assessments import source_version

    before = snapshot_run(run_dir) if run_dir else None
    context = _settled_context([run_dir]) if run_dir else None
    compared = compare_external_assessments(assessment_paths, expected_tenant_id=expected_tenant_id, run_dir=run_dir)
    def hide_artifact_paths(value: Any) -> None:
        if isinstance(value, dict):
            for key, item in value.items():
                if key == "artifact_path" and isinstance(item, str) and Path(item).is_absolute():
                    try:
                        value[key] = str(Path(item).relative_to(mcp_root()))
                    except ValueError:
                        value[key] = Path(item).name
                else:
                    hide_artifact_paths(item)
        elif isinstance(value, list):
            for item in value:
                hide_artifact_paths(item)

    hide_artifact_paths(compared)
    # A legacy assessment file may hold any text as source_version; the MCP result shows only a version number.
    for assessment in compared.get("assessments", []):
        if isinstance(assessment, dict) and "source_version" in assessment:
            assessment["source_version"] = source_version(assessment["source_version"])
    result = redact_payload(compared, run_dirs=[run_dir] if run_dir else [], context=context, profile=PROFILE_SHAREABLE)
    if run_dir and before is not None:
        assert_snapshot_stable(run_dir, before)
    return result


def preview_report(
    run_dir: str,
    format_name: str = "json",
    include_sections: str = "",
    exclude_sections: str = "",
) -> dict[str, Any]:
    from .reporting import preview_report as _preview_report

    include = [item.strip() for item in include_sections.split(",") if item.strip()]
    exclude = [item.strip() for item in exclude_sections.split(",") if item.strip()]
    return _preview_report(
        run_dir=run_dir,
        format_name=format_name,
        include_sections=include or None,
        exclude_sections=exclude or None,
        profile=PROFILE_SHAREABLE,
    )


def analyze_report(run_dir: str) -> dict[str, Any]:
    from .reporting import analyze_report as _analyze_report

    before = snapshot_run(run_dir)
    result = redact_payload(_analyze_report(run_dir), run_dirs=[run_dir], profile=PROFILE_SHAREABLE)
    assert_snapshot_stable(run_dir, before)
    return result


def read_local_answer(run_dir: str) -> dict[str, Any]:
    """The run's local answer re-checked against its rule assessment (``local_answer.load_answer``), shareable
    redaction applied; runs no model and writes nothing. The printed ``text`` is left out and named in
    ``fields_omitted``. ``status: unavailable`` with the reason when the run has no answer or it does not check."""
    from .local_answer import LocalAnswerError, load_answer

    before = snapshot_run(run_dir)
    try:
        answer = load_answer(run_dir)
    except LocalAnswerError as exc:
        answer = {"status": "unavailable", "detail": str(exc)}
    else:
        # The printed answer repeats the summary and every item's own text.
        answer = {**{key: value for key, value in answer.items() if key != "text"}, "fields_omitted": ["text"]}
    result = redact_payload(answer, run_dirs=[run_dir], profile=PROFILE_SHAREABLE)
    assert_snapshot_stable(run_dir, before)
    return result


def api_inventory(run_dir: str) -> dict[str, Any]:
    from .reporting import api_call_inventory as _api_call_inventory

    before = snapshot_run(run_dir)
    result = redact_payload(_api_call_inventory(run_dir), run_dirs=[run_dir], profile=PROFILE_SHAREABLE)
    assert_snapshot_stable(run_dir, before)
    return result


def permissions_ledger(run_dir: str) -> dict[str, Any]:
    from .reporting import permissions_ledger as _permissions_ledger

    before = snapshot_run(run_dir)
    result = redact_payload(_permissions_ledger(run_dir), run_dirs=[run_dir], profile=PROFILE_SHAREABLE)
    assert_snapshot_stable(run_dir, before)
    return result


def proof_table(run_dir: str) -> dict[str, Any]:
    from .reporting import proof_table as _proof_table

    before = snapshot_run(run_dir)
    result = redact_payload(_proof_table(run_dir), run_dirs=[run_dir], profile=PROFILE_SHAREABLE)
    assert_snapshot_stable(run_dir, before)
    return result


def enterprise_handoff(run_dir: str) -> dict[str, Any]:
    from .reporting import enterprise_handoff as _enterprise_handoff

    before = snapshot_run(run_dir)
    context = _settled_context([run_dir])
    result = redact_payload(_enterprise_handoff(run_dir), run_dirs=[run_dir], context=context, profile=PROFILE_SHAREABLE)
    assert_snapshot_stable(run_dir, before)
    return result


_INTEGRITY_STATUSES = frozenset({"verified", "mismatch", "invalid", "absent"})
_FINALIZED_UNDER = "The run was finalized under contract "
_DATED_CONTRACT = re.compile(
    _FINALIZED_UNDER + r"\d{4}-\d{2}-\d{2}, which writes bundle-hashes\.json, but the pack carries no copy of it\."
)


def _own_pack_messages(result: dict[str, Any]) -> dict[str, Any]:
    """The verification with no pack text inside an issue's ``message``, which reads as Auditex's own sentence: an
    integrity status or contract version Auditex never writes is called unrecognised instead of being quoted."""
    status = result.get("source_integrity_status")
    issues = []
    for issue in result.get("issues") or []:
        message = str(issue.get("message") or "")
        if issue.get("code") == "source_integrity_status_inconsistent" and status and status not in _INTEGRITY_STATUSES:
            issue = {**issue, "message": "The pack carries bundle-hashes.json but its manifest gives the run's integrity as "
                                         "an unrecognised value, not verified."}
        elif message.startswith(_FINALIZED_UNDER) and not _DATED_CONTRACT.fullmatch(message):
            issue = {**issue, "message": "The run was finalized under an unrecognised contract version, and the pack "
                                         "carries no copy of bundle-hashes.json."}
        issues.append(issue)
    return {**result, "issues": issues}


def verify_customer_pack(
    pack_dir: str,
    expect_manifest_sha256: str | None = None,
    expect_checksums_sha256: str | None = None,
) -> dict[str, Any]:
    from .reporting import verify_enterprise_handoff_pack

    return redact_payload(
        _own_pack_messages(verify_enterprise_handoff_pack(
            pack_dir,
            expect_manifest_sha256=expect_manifest_sha256,
            expect_checksums_sha256=expect_checksums_sha256,
        )),
        paths=[pack_dir],
        profile=PROFILE_SHAREABLE,
    )


def list_available_exporters() -> dict[str, Any]:
    from .exporters import list_exporters

    return _with_static_citations(
        {"exporters": list_exporters()},
        [{"artifact_path": "src/auditex/exporters.py", "reason": "Built-in exporter registry and plugin discovery path."}],
    )


def preview_notification(run_dir: str, sink: str = "teams") -> dict[str, Any]:
    from .notify import send_notification

    return send_notification(run_dir=run_dir, sink=sink, dry_run=True)


def rules_inventory(
    tag: str = "",
    path_prefix: str = "",
    platform: str = "",
    product_family: str = "",
    license_tier: str = "",
    audit_level: str = "",
) -> dict[str, Any]:
    rows = list_rule_inventory(
        tag=tag or None,
        path_prefix=path_prefix or None,
        platform=platform or None,
        product_family=product_family or None,
        license_tier=license_tier or None,
        audit_level=audit_level or None,
    )
    return _with_static_citations(
        {"count": len(rows), "rules": rows},
        [
            {"artifact_path": "src/auditex/rules.py", "reason": "Rule inventory filtering and row shaping."},
            {"artifact_path": "configs/rule-packs.json", "reason": "Shipped rule pack source for MCP inventory results."},
        ],
    )


def _build_mcp_parser() -> argparse.ArgumentParser:
    parser = build_argument_parser(allow_abbrev=False, prog="auditex-mcp", description="Auditex MCP server.")
    parser.add_argument("--version", action="version", version=package_version_line("auditex-mcp"))
    parser.add_argument(
        "--enable-active-tools", action="store_true",
        help="Also list the tools that write local files or reach a service (audits, probes, offline validation, "
             "Google doctor); by default only offline read tools are listed. Same as AUDITEX_MCP_ENABLE_ACTIVE_TOOLS=1.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    include_active = None
    if argv:
        if argv[0] in {"-h", "--help", "help"}:
            _build_mcp_parser().print_help()
            return 0
        if argv[0] == "--version":
            print(package_version_line("auditex-mcp"))
            return 0
        from azure_tenant_audit.cli_guard import parse_guarded
        if parse_guarded(_build_mcp_parser(), argv).enable_active_tools:
            include_active = True

    try:
        mcp_root()
    except McpPathError as exc:
        print(f"auditex-mcp: {exc}", file=sys.stderr)
        return 2

    try:
        from mcp.server.mcpserver import MCPServer
    except ImportError:
        from .bootstrap import extra_install_command

        print(f"Install Auditex with the MCP extra: {extra_install_command('mcp')}", file=sys.stderr)
        return 2

    server = build_server(MCPServer, include_active=include_active)
    _install_shutdown_handlers()
    server.run()
    return 0


def build_server(server_class: Any, *, include_active: bool | None = None) -> Any:
    """The MCP server as ``main`` runs it: instructions, the listed tools as served, bounded error text."""
    server = build_mcp_server(server_class, "auditex", instructions=SERVER_INSTRUCTIONS)
    register_mcp_tools(server, tool_handlers(), include_active=include_active)
    return server


def _install_shutdown_handlers() -> None:
    """On SIGTERM or SIGHUP, stop the commands this server started, then end as the signal would (R063).

    A command runs in its own session (so a timeout can stop its whole process group), which means a signal sent to
    the server's process group no longer reaches it; without this a terminated server would leave an audit running.
    """
    from .command_runner import install_signal_stop

    install_signal_stop(("SIGTERM", "SIGHUP"))


_NOT_FOUND_HINT = ("pass the run folder as the task or an earlier result named it (run_dir or run_dir_ref), "
                   "without adding a folder prefix such as runs/")
_NOT_FOUND_SHOWN_MAX = 200


def _bind_tool_run(context: Any, path: str) -> None:
    """Bind a run argument; a well-formed in-root path with no run behind it is answered as not found (the caller's
    own root-relative spelling, shaped), every other refusal as before. A spelling that shaping would change, or
    that does not sit under the MCP root, keeps the ordinary refusal."""
    try:
        shown = relpath(path, mcp_root())
    except (ValueError, McpPathError):
        shown = ""
    shown = Path(shown).as_posix() if shown else ""
    plain = (shown not in ("", ".", "..") and not shown.startswith("../") and shape_text(shown) == shown
             and not any(unicodedata.category(char).startswith("C") for char in shown)
             and "[host path]" not in shown and len(shown) <= _NOT_FOUND_SHOWN_MAX)
    if not plain:
        context.bind_run(path)
        return
    bind_run_or_not_found(context, path, shown, _NOT_FOUND_HINT)


def _guard_tool(handler):
    signature = inspect.signature(handler)

    @wraps(handler)
    def guarded(*args, **kwargs):
        bound = signature.bind(*args, **kwargs)
        bound.apply_defaults()
        with guard_session() as context:
            for name in ("run_dir", "run_dirs", "run_a", "run_b", "baseline_run_dir", "current_run_dir"):
                value = bound.arguments.get(name)
                paths = value if isinstance(value, (list, tuple)) else [value]
                for path in paths:
                    if isinstance(path, str) and path:
                        _bind_tool_run(context, path)
            for name, field in (("input_path", "input"), ("assessment_paths", "assessment"),
                                ("sample_path", "sample"), ("config_path", "config")):
                if name not in bound.arguments:
                    continue
                value = bound.arguments[name]
                parameter = signature.parameters[name]
                if parameter.default is not inspect.Parameter.empty and value == parameter.default:
                    continue  # shipped resource default
                paths = value if isinstance(value, (list, tuple)) else [value]
                for path in paths:
                    if isinstance(path, str) and path:
                        with open_pinned_binary(path, field=field, context=context):
                            pass
            return handler(*bound.args, **bound.kwargs)
    return guarded


def tool_handlers() -> dict[str, Any]:
    """The MCP tool handlers by name.

    Tools take no bearer token, client secret or auth context: Microsoft 365 tools take the reader app's client ID
    and confined paths to its certificate key and password file. Filesystem arguments are confined to the MCP root
    by ``register_mcp_tools`` (see ``mcp_registry`` and ``mcp_paths``).
    """
    def auditex_list_profiles() -> dict[str, Any]:
        return list_profiles()

    def auditex_list_collectors(config_path: str = "configs/collector-definitions.json", provider: str = "m365") -> dict[str, Any]:
        return list_collectors(config_path=config_path, provider=provider)

    def auditex_list_adapters() -> dict[str, Any]:
        return list_adapters()

    def auditex_list_response_actions() -> dict[str, Any]:
        return list_response_actions()

    def auditex_setup_guide(
        provider: str,
        collector_preset: str = "",
        collectors: str = "",
        exclude: str = "",
        auth: str = "domain-delegation",
        tenant_name: str = "CLIENT",
        tenant_id: str = "<tenant-id-or-domain>",
        domain: str = "example.com",
        customer_id: str = "my_customer",
        subject: str = "admin@example.com",
        service_account_key: str = "/path/to/service-account.json",
        oauth_client: str = "/path/to/oauth-client.json",
        token_cache: str = "",
        auditor_profile: str = "global-reader",
        plane: str = "full",
    ) -> dict[str, Any]:
        return setup_guide(
            provider=provider,
            collector_preset=collector_preset,
            collectors=collectors,
            exclude=exclude,
            auth=auth,
            tenant_name=tenant_name,
            tenant_id=tenant_id,
            domain=domain,
            customer_id=customer_id,
            subject=subject,
            service_account_key=service_account_key,
            oauth_client=oauth_client,
            token_cache=token_cache,
            auditor_profile=auditor_profile,
            plane=plane,
        )

    def auditex_contract_schema_manifest(schema_dir: str = "schemas") -> dict[str, Any]:
        return contract_schema_inventory(schema_dir=schema_dir)

    def auditex_run_offline_validation(
        tenant_name: str,
        out_dir: str = "outputs/offline",
        sample_path: str = "examples/sample_audit_bundle/sample_result.json",
    ) -> dict[str, Any]:
        command = build_cli_command(
            tenant_name=tenant_name,
            out_dir=out_dir,
            auditor_profile="auto",
            offline=True,
            sample_path=sample_path,
        )
        return run_cli_command(command, scrub_operator_inputs=True)

    def auditex_run_certificate_audit(
        tenant_name: str,
        certificate_path: str,
        certificate_thumbprint: str,
        tenant_id: str = "",
        client_id: str = "",
        certificate_password_env: str = "",
        certificate_password_file: str = "",
        out_dir: str = "outputs/live",
        auditor_profile: str = "global-reader",
        plane: str = "full",
        collectors: str = "",
        collector_preset: str = "",
        since: str = "",
        until: str = "",
    ) -> dict[str, Any]:
        try:
            command = build_cli_command(
                tenant_name=tenant_name,
                tenant_id=tenant_id or None,
                out_dir=out_dir,
                auditor_profile=auditor_profile,
                plane=plane,
                client_id=client_id or None,
                certificate_path=certificate_path,
                certificate_thumbprint=certificate_thumbprint,
                certificate_password_env=certificate_password_env or None,
                certificate_password_file=certificate_password_file or None,
                collectors=collectors or None,
                collector_preset=collector_preset or None,
                since=since or None,
                until=until or None,
            )
        except ValueError as exc:
            return {"status": "blocked", "error": str(exc)}
        return run_cli_command(command, resumable=True)

    def auditex_google_doctor(
        auth: str = "domain-delegation",
        domain: str = "",
        customer_id: str = "",
        subject: str = "",
        service_account_key: str = "",
        oauth_client: str = "",
        token_cache: str = "",
    ) -> dict[str, Any]:
        command = build_google_command(
            google_command="doctor",
            auth=auth,
            domain=domain,
            customer_id=customer_id,
            subject=subject,
            service_account_key=service_account_key,
            oauth_client=oauth_client,
            token_cache=token_cache,
            json_output=True,
        )
        return run_cli_command(command)

    def auditex_google_probe(
        tenant_name: str = "google-workspace",
        out_dir: str = "outputs/google-probes",
        auth: str = "domain-delegation",
        domain: str = "",
        customer_id: str = "",
        subject: str = "",
        service_account_key: str = "",
        oauth_client: str = "",
        token_cache: str = "",
        collector_preset: str = "core-security",
        collectors: str = "",
        exclude: str = "",
        top: int = 1,
        page_size: int = 1,
    ) -> dict[str, Any]:
        command = build_google_command(
            tenant_name=tenant_name,
            out_dir=out_dir,
            google_command="probe",
            auth=auth,
            domain=domain,
            customer_id=customer_id,
            subject=subject,
            service_account_key=service_account_key,
            oauth_client=oauth_client,
            token_cache=token_cache,
            collector_preset=collector_preset,
            collectors=collectors or None,
            exclude=exclude or None,
            top=top,
            page_size=page_size,
        )
        return run_cli_command(command)

    def auditex_run_google_workspace_audit(
        tenant_name: str = "google-workspace",
        out_dir: str = "outputs/google",
        auth: str = "domain-delegation",
        domain: str = "",
        customer_id: str = "",
        subject: str = "",
        service_account_key: str = "",
        oauth_client: str = "",
        token_cache: str = "",
        collector_preset: str = "core-security",
        collectors: str = "",
        exclude: str = "",
        top: int | None = None,
        page_size: int | None = None,
        since: str = "",
        until: str = "",
        run_name: str = "",
    ) -> dict[str, Any]:
        command = build_google_command(
            tenant_name=tenant_name,
            out_dir=out_dir,
            google_command="run",
            auth=auth,
            domain=domain,
            customer_id=customer_id,
            subject=subject,
            service_account_key=service_account_key,
            oauth_client=oauth_client,
            token_cache=token_cache,
            collector_preset=collector_preset,
            collectors=collectors or None,
            exclude=exclude or None,
            top=top,
            page_size=page_size,
            since=since,
            until=until,
            run_name=run_name,
        )
        return run_cli_command(command)

    def auditex_summarize_run(run_dir: str) -> dict[str, Any]:
        return summarize_run(run_dir)

    def auditex_diff_runs(run_a: str, run_b: str, classic: bool = False) -> dict[str, Any]:
        return diff_runs(run_a, run_b, classic=classic)

    def auditex_compare_runs(run_dirs: list[str], allow_cross_tenant: bool = False, classic: bool = False) -> dict[str, Any]:
        return compare_many_runs(run_dirs, allow_cross_tenant=allow_cross_tenant, classic=classic)

    def auditex_normalize_external_assessment(
        source: str, input_path: str, tenant_id: str | None = None,
    ) -> dict[str, Any]:
        return normalize_external_assessment(source, input_path, tenant_id=tenant_id)

    def auditex_compare_external_assessments(
        assessment_paths: list[str], expected_tenant_id: str | None = None, run_dir: str | None = None,
    ) -> dict[str, Any]:
        return compare_external_assessment_files(assessment_paths, expected_tenant_id=expected_tenant_id, run_dir=run_dir)

    def auditex_probe_live(
        tenant_name: str,
        certificate_path: str,
        certificate_thumbprint: str,
        tenant_id: str = "",
        client_id: str = "",
        certificate_password_env: str = "",
        certificate_password_file: str = "",
        out_dir: str = "outputs/probes",
        auditor_profile: str = "global-reader",
        surface: str = "all",
        collector_preset: str = "",
        since: str = "",
        until: str = "",
        allow_lab_response: bool = False,
    ) -> dict[str, Any]:
        try:
            command = build_probe_command(
                tenant_name=tenant_name,
                tenant_id=tenant_id or None,
                out_dir=out_dir,
                auditor_profile=auditor_profile,
                surface=surface,
                collector_preset=collector_preset or None,
                since=since or None,
                until=until or None,
                allow_lab_response=allow_lab_response,
                client_id=client_id or None,
                certificate_path=certificate_path,
                certificate_thumbprint=certificate_thumbprint,
                certificate_password_env=certificate_password_env or None,
                certificate_password_file=certificate_password_file or None,
            )
        except ValueError as exc:
            return {"status": "blocked", "error": str(exc)}
        return run_cli_command(command)

    def auditex_probe_summarize(run_dir: str) -> dict[str, Any]:
        return summarize_run(run_dir)

    def auditex_list_blockers(run_dir: str) -> dict[str, Any]:
        return list_blockers(run_dir)

    def auditex_report_preview(
        run_dir: str,
        format_name: str = "json",
        include_sections: str = "",
        exclude_sections: str = "",
    ) -> dict[str, Any]:
        return preview_report(
            run_dir=run_dir,
            format_name=format_name,
            include_sections=include_sections,
            exclude_sections=exclude_sections,
        )

    def auditex_report_analyze(run_dir: str) -> dict[str, Any]:
        return analyze_report(run_dir)

    def auditex_local_answer(run_dir: str) -> dict[str, Any]:
        return read_local_answer(run_dir)

    def auditex_api_inventory(run_dir: str) -> dict[str, Any]:
        return api_inventory(run_dir)

    def auditex_permissions_ledger(run_dir: str) -> dict[str, Any]:
        return permissions_ledger(run_dir)

    def auditex_proof_table(run_dir: str) -> dict[str, Any]:
        return proof_table(run_dir)

    def auditex_enterprise_handoff(run_dir: str) -> dict[str, Any]:
        return enterprise_handoff(run_dir)

    def auditex_verify_customer_pack(
        pack_dir: str,
        expect_manifest_sha256: str | None = None,
        expect_checksums_sha256: str | None = None,
    ) -> dict[str, Any]:
        return verify_customer_pack(pack_dir, expect_manifest_sha256, expect_checksums_sha256)

    def auditex_export_list() -> dict[str, Any]:
        return list_available_exporters()

    def auditex_notify_preview(run_dir: str, sink: str = "teams") -> dict[str, Any]:
        return preview_notification(run_dir=run_dir, sink=sink)

    def auditex_rules_inventory(
        tag: str = "",
        path_prefix: str = "",
        product_family: str = "",
        license_tier: str = "",
        audit_level: str = "",
    ) -> dict[str, Any]:
        return rules_inventory(
            tag=tag,
            path_prefix=path_prefix,
            product_family=product_family,
            license_tier=license_tier,
            audit_level=audit_level,
        )

    def auditex_run_response_action(
        tenant_name: str,
        action: str,
        tenant_id: str = "organizations",
        out_dir: str = "outputs/response",
        auditor_profile: str = "exchange-reader",
        target: str = "",
        intent: str = "",
        since: str = "",
        until: str = "",
        run_name: str = "",
        execute: bool = False,
        allow_write: bool = False,
        allow_lab_response: bool = False,
        adapter_override: str = "",
        command_override: str = "",
        allow_adapter_override: bool = False,
        allow_command_override: bool = False,
    ) -> dict[str, Any]:
        command = build_response_command(
            tenant_name=tenant_name,
            out_dir=out_dir,
            action=action,
            tenant_id=tenant_id,
            auditor_profile=auditor_profile,
            target=target or None,
            intent=intent,
            since=since or None,
            until=until or None,
            run_name=run_name or None,
            execute=execute,
            allow_write=allow_write,
            allow_lab_response=allow_lab_response,
            adapter_override=adapter_override or None,
            command_override=command_override or None,
            allow_adapter_override=allow_adapter_override,
            allow_command_override=allow_command_override,
        )
        return run_cli_command(command)

    return {name: _guard_tool(value) for name, value in locals().items() if name.startswith("auditex_") and callable(value)}


if __name__ == "__main__":
    raise SystemExit(main())
