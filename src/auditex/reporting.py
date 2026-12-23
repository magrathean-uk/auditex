"""The reports, exports, handoff and customer packs of a run: the names other modules use.

The code is in the ``report_*`` modules. Each imports only the ones before it in this order: ``report_text``,
``report_reader`` and ``report_policies``, the renderers (``report_ledgers``, ``report_markdown``, ``report_html``,
``report_exports``, ``report_ce_plus``), ``report_render``, ``report_handoff``, ``report_pack`` and ``report_pack_verify``.
"""
from __future__ import annotations

from .report_ce_plus import (
    ce_plus_practice_run,
    render_ce_plus_html,
    render_ce_plus_markdown,
)
from .report_exports import (
    AUDITEX_OSCAL_NS,
    AUDITEX_SARIF_TOOL_URI,
    CSV_ACTION_PLAN_NOTICE,
    EXPORT_FINGERPRINT_KEY_ENV,
    csv_safe_cell,
    export_fingerprint_key,
    export_tenant_scope,
    render_oscal,
    render_sarif,
    stable_export_keys,
)
from .report_handoff import enterprise_handoff, render_enterprise_handoff_markdown
from .report_ledgers import (
    api_call_inventory,
    permissions_ledger,
    proof_table,
    render_api_call_inventory_markdown,
    render_permissions_ledger_markdown,
    render_proof_table_markdown,
)
from .report_pack import (
    BundleIntegrityError,
    PackOutputError,
    write_enterprise_handoff_pack,
)
from .report_pack_verify import verify_enterprise_handoff_pack
from .report_policies import (
    GWS_POLICY_EXPLANATIONS_TITLE,
    POLICY_EXPLANATIONS_TITLE,
    UNUSABLE_ASSESSMENT_NOTICE,
    keep_gws_title,
)
from .report_render import (
    FORMAT_EXTENSIONS,
    FindingsUnavailableError,
    UnknownReportSectionError,
    analyze_report,
    load_report_bundle,
    preview_report,
    render_report,
    validate_section_names,
)
from .report_text import (
    DATA_NOT_INCLUDED,
    DATA_NOT_RECORDED,
    REPORT_DISCLAIMER,
    display_text,
    markdown_inline,
)

__all__ = [
    "AUDITEX_OSCAL_NS",
    "AUDITEX_SARIF_TOOL_URI",
    "BundleIntegrityError",
    "CSV_ACTION_PLAN_NOTICE",
    "DATA_NOT_INCLUDED",
    "DATA_NOT_RECORDED",
    "EXPORT_FINGERPRINT_KEY_ENV",
    "FORMAT_EXTENSIONS",
    "FindingsUnavailableError",
    "GWS_POLICY_EXPLANATIONS_TITLE",
    "POLICY_EXPLANATIONS_TITLE",
    "PackOutputError",
    "REPORT_DISCLAIMER",
    "UNUSABLE_ASSESSMENT_NOTICE",
    "UnknownReportSectionError",
    "analyze_report",
    "api_call_inventory",
    "ce_plus_practice_run",
    "csv_safe_cell",
    "display_text",
    "enterprise_handoff",
    "export_fingerprint_key",
    "export_tenant_scope",
    "keep_gws_title",
    "load_report_bundle",
    "markdown_inline",
    "permissions_ledger",
    "preview_report",
    "proof_table",
    "render_api_call_inventory_markdown",
    "render_ce_plus_html",
    "render_ce_plus_markdown",
    "render_enterprise_handoff_markdown",
    "render_oscal",
    "render_permissions_ledger_markdown",
    "render_proof_table_markdown",
    "render_report",
    "render_sarif",
    "stable_export_keys",
    "validate_section_names",
    "verify_enterprise_handoff_pack",
    "write_enterprise_handoff_pack",
]
