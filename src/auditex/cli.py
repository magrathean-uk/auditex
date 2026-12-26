from __future__ import annotations

import argparse
import html
import json
import os
import stat
import sys
from collections.abc import Callable
from datetime import UTC, datetime
from functools import wraps
from pathlib import Path
from typing import Any

from azure_tenant_audit.auth_runtime import removed_auth_flag
from azure_tenant_audit.breach import window_days_arg as breach_window_days_arg
from azure_tenant_audit.cli import AS_OF_HELP, parse_as_of
from azure_tenant_audit.cli import main as tenant_audit_main
from azure_tenant_audit.cli_guard import RunArgumentRefusal, guarded_cli, parse_guarded
from azure_tenant_audit.config import CERTIFICATE_WAY
from azure_tenant_audit.guarded_io import guard_session, open_private_output
from azure_tenant_audit.output_redaction import (
    PROFILE_LOCAL,
    PROFILE_SHAREABLE,
    ContextIncompleteError,
    Snapshot,
    assert_snapshot_stable,
    context_for_run,
    redact_output,
    snapshot_run,
    temporary_key_note,
)
from azure_tenant_audit.presets import load_collector_presets, preset_collectors
from azure_tenant_audit.private_io import make_private_dirs, write_private_text
from azure_tenant_audit.probe import ProbeConfig, probe_mode_choices, run_live_probe
from azure_tenant_audit.profiles import profile_choices
from azure_tenant_audit.response import ResponseConfig, response_actions, run_response
from azure_tenant_audit.secret_hygiene import build_argument_parser
from azure_tenant_audit.versioning import package_version_line

from .bootstrap import print_doctor_report, run_setup
from .features import response_disabled_message, response_enabled
from .google_workspace.run import (
    GoogleRunConfig,
    google_doctor,
    run_google_live,
    run_google_offline,
    run_google_probe,
)
from .guided import build_guided_parser, run_guided
from .mcp_server import list_blockers_raw as list_blockers
from .mcp_server import summarize_run_raw as summarize_run
from .rules import list_rule_inventory, list_rule_packs
from .setup_guide import build_setup_guide, render_setup_guide_markdown

REPORT_FORMAT_CHOICES = ("json", "md", "csv", "html", "sarif", "oscal")
# The tenant administrator's guide to every permission, role and setting of the reader app (DEC-107).
READER_APP_GUIDE = "docs/guides/reader-app-permissions.md"
AUTH_REMOVED_MESSAGE = (
    "auditex auth was removed: Microsoft 365 audits sign in only as the reader app with a certificate, so there is "
    "no sign-in, token or saved connection to manage. Pass --client-id, --certificate-path and "
    "--certificate-thumbprint to auditex run or auditex probe live; the grant is in " + READER_APP_GUIDE + "."
)


def _refuse_removed_auth_flag(parser: Any, argv: list[str]) -> None:
    """Refuse a removed sign-in flag by name with the one way, before argparse could echo its value."""
    removed = removed_auth_flag(argv)
    if removed is not None:
        parser.error_prevalidated(f"{removed} was removed. {CERTIFICATE_WAY}; see {READER_APP_GUIDE}.")


def _probe_mode_choices() -> tuple[str, ...]:
    modes = tuple(mode for mode in probe_mode_choices() if mode != "response")
    return (*modes, "response") if response_enabled() else modes


def _build_root_parser() -> argparse.ArgumentParser:
    parser = build_argument_parser(
        allow_abbrev=False,
        prog="auditex",
        description="Auditex operator CLI.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Review a finished run (read-only):\n"
            "  auditex summarize <run-dir>        JSON summary of one run\n"
            "  auditex blockers <run-dir>         JSON list of the blockers the run recorded\n"
            "  auditex diff <run-a> <run-b>       JSON diff of two runs; exit 1 when the pair is blocked\n"
            "  auditex compare --run-dir <run> --run-dir <run>\n"
            "                                     comparison of runs; exit 0 even when blocked, read its status\n"
            "\n"
            "Use `auditex run ...` for explicit raw audit runs.\n"
            "Legacy raw flags like `auditex --tenant-name ...` still work."
        ),
    )
    parser.add_argument("--version", action="version", version=package_version_line())
    subparsers = parser.add_subparsers(dest="command")
    subparsers.add_parser("setup", allow_abbrev=False, help="Bootstrap local runtime dependencies.")
    subparsers.add_parser("setup-guide", allow_abbrev=False, help="Print provider setup scopes, roles, and verification commands.")
    subparsers.add_parser("doctor", allow_abbrev=False, help="Show local runtime readiness (Python, PowerShell, Exchange module).")
    subparsers.add_parser("guided-run", allow_abbrev=False, help="Run the guided reader-app audit with a certificate.")
    subparsers.add_parser("demo", allow_abbrev=False, help="Walk through Auditex on a fictional, synthetic tenant (offline).")
    subparsers.add_parser("run", allow_abbrev=False, help="Run a raw tenant audit.")
    subparsers.add_parser("probe", allow_abbrev=False, help="Run or summarize capability probes.")
    if response_enabled():
        subparsers.add_parser("response", allow_abbrev=False, help="Run lab-only response actions.")
    subparsers.add_parser("compare", allow_abbrev=False, help="Compare completed runs.")
    # main() handles the run paths directly. These parsers supply the command list and per-command help.
    subparsers.add_parser("summarize", allow_abbrev=False, usage="auditex summarize <run-dir>",
                          help="Summarize a finished run.", description="Print a JSON summary of a finished run.")
    subparsers.add_parser("blockers", allow_abbrev=False, usage="auditex blockers <run-dir>",
                          help="List a finished run's blockers.", description="Print the blockers recorded in a finished run as JSON.")
    subparsers.add_parser("diff", allow_abbrev=False, usage="auditex diff <run-a> <run-b>",
                          help="Diff two finished runs.", description="Print the changes from run A to run B as JSON. A blocked comparison exits 1.")
    subparsers.add_parser("report", allow_abbrev=False, help="Preview or render reports from a run.")
    subparsers.add_parser("export", allow_abbrev=False, help="List and run exporters.")
    subparsers.add_parser("assessment", allow_abbrev=False, help="Import and compare local Microsoft assessment reports.")
    subparsers.add_parser("assess", allow_abbrev=False, help="Write the rule-only SCuBA assessment for a finished run; rows without a rule are not assessed.")
    subparsers.add_parser("explain", allow_abbrev=False, help="Answer what is wrong (worst first) and right in a finished run with a local model; also auditex run --explain.")
    subparsers.add_parser("notify", allow_abbrev=False, help="Build or send post-run notifications.")
    subparsers.add_parser("rules", allow_abbrev=False, help="Inspect built-in rule packs.")
    subparsers.add_parser("google", allow_abbrev=False, help="Run Google Workspace audit flows.")
    subparsers.add_parser("gate", allow_abbrev=False, help="Severity-threshold gate for CI integration.")
    subparsers.add_parser("gate-drift", allow_abbrev=False, help="Check for new or worsened findings, changes to accepted risk and expired waivers.")
    subparsers.add_parser("verify", allow_abbrev=False, help="Check downloaded Auditex release files: hashes, SBOM, signed tag, PyPI provenance.")
    return parser


def _announce_blocked(command: str, result: object) -> None:
    """Say on stderr why a comparison was blocked, so a blocked pair is not read as 'no differences'."""
    if isinstance(result, dict) and result.get("status") == "blocked":
        code = f" ({result['code']})" if result.get("code") else ""
        print(f"auditex {command}: blocked{code}: {result.get('reason') or 'no reason recorded'}; no comparison was made.",
              file=sys.stderr)


def compare_runs(
    run_dirs: list[str],
    *,
    allow_cross_tenant: bool = False,
    classic: bool = False,
    expect_manifest_sha256: dict[str, str] | None = None,
) -> dict[str, object]:
    from .compare import compare_runs as _compare_runs

    return _compare_runs(
        run_dirs,
        allow_cross_tenant=allow_cross_tenant,
        classic=classic,
        expect_manifest_sha256=expect_manifest_sha256,
    )


def render_report(
    *,
    run_dir: str,
    format_name: str,
    include_sections: list[str] | None = None,
    exclude_sections: list[str] | None = None,
    output_path: str | None = None,
) -> dict[str, object]:
    from .reporting import render_report as _render_report

    return _render_report(
        run_dir=run_dir,
        format_name=format_name,
        include_sections=include_sections,
        exclude_sections=exclude_sections,
        output_path=output_path,
        profile=PROFILE_LOCAL,
    )


def _announce_written_report(command: str, result: object, *, profile: str, format_name: str) -> None:
    """Say on stderr (stdout stays the JSON receipt) which handling profile a written report has, since the local
    report and the shareable export both default to the same file name, and flag an action-plan CSV."""
    if not isinstance(result, dict):
        return
    path = result.get("output_path")
    if path is None:
        artifacts = result.get("artifacts")
        path = next((row.get("path") for row in artifacts if isinstance(row, dict)), None) if isinstance(artifacts, list) else None
    meaning = ("local profile: unmasked, for the operator only, not for sharing" if profile == PROFILE_LOCAL
               else "shareable profile: identifiers masked; check it before it leaves your hands")
    print(f"auditex {command}: wrote {format_name} to {path or 'the output file'} ({meaning}).", file=sys.stderr)
    integrity = result.get("integrity")
    if isinstance(integrity, dict) and integrity.get("status") in {"mismatch", "invalid"}:
        print(f"auditex {command}: warning: the run folder fails its integrity check: {integrity.get('summary')}", file=sys.stderr)
    sections = result.get("sections")
    if format_name == "csv" and isinstance(sections, list) and "findings" not in sections:
        print(f"auditex {command}: this CSV holds action plan rows, not findings (the findings section was not "
              "selected); its closing row_source row says so.", file=sys.stderr)


def analyze_report(run_dir: str) -> dict[str, object]:
    from .reporting import analyze_report as _analyze_report

    return _analyze_report(run_dir)


def api_call_inventory(run_dir: str) -> dict[str, object]:
    from .reporting import api_call_inventory as _api_call_inventory

    return _api_call_inventory(run_dir)


def permissions_ledger(run_dir: str) -> dict[str, object]:
    from .reporting import permissions_ledger as _permissions_ledger

    return _permissions_ledger(run_dir)


def ce_plus_practice_run(run_dir: str, as_of: datetime | None = None) -> dict[str, object]:
    from .reporting import ce_plus_practice_run as _ce_plus_practice_run

    return _ce_plus_practice_run(run_dir, as_of=as_of if as_of is not None else datetime.now(UTC))


def proof_table(run_dir: str) -> dict[str, object]:
    from .reporting import proof_table as _proof_table

    return _proof_table(run_dir)


def enterprise_handoff(run_dir: str) -> dict[str, object]:
    from .reporting import enterprise_handoff as _enterprise_handoff

    context = context_for_run(run_dir)
    redact_output({}, profile=PROFILE_SHAREABLE, context=context)
    assert_snapshot_stable(run_dir, context.snapshot)
    return _enterprise_handoff(run_dir)


def write_customer_pack(run_dir: str, output_dir: str) -> dict[str, object]:
    from .reporting import write_enterprise_handoff_pack

    return write_enterprise_handoff_pack(run_dir, output_dir)


def verify_customer_pack(
    pack_dir: str,
    *,
    expect_manifest_sha256: str | None = None,
    expect_checksums_sha256: str | None = None,
    expect_pack_manifest_sha256: str | None = None,
) -> dict[str, object]:
    from .reporting import verify_enterprise_handoff_pack

    return verify_enterprise_handoff_pack(
        pack_dir,
        expect_manifest_sha256=expect_manifest_sha256,
        expect_checksums_sha256=expect_checksums_sha256,
        expect_pack_manifest_sha256=expect_pack_manifest_sha256,
    )


def list_exporters() -> list[dict[str, object]]:
    from .exporters import list_exporters as _list_exporters

    return _list_exporters()


def run_exporter(
    *,
    name: str,
    run_dir: str,
    include_sections: list[str] | None = None,
    exclude_sections: list[str] | None = None,
    output_path: str | None = None,
) -> dict[str, object]:
    from .exporters import run_exporter as _run_exporter

    return _run_exporter(
        name=name,
        run_dir=run_dir,
        include_sections=include_sections,
        exclude_sections=exclude_sections,
        output_path=output_path,
    )


def _warn_findings_unavailable(command: str, run_dir: str) -> None:
    """Say on stderr that a written report shows no findings because their source is missing or cannot be read."""
    from .run_bundle import RunBundle

    state = RunBundle(run_dir).finding_source_state()
    if state in {"missing", "unreadable"}:
        print(f"auditex {command}: the run's findings source is {state}; an empty findings list in this report does not "
              "mean that there are no findings", file=sys.stderr)


def send_notification(*, run_dir: str, sink: str, dry_run: bool = True) -> dict[str, object]:
    from .notify import send_notification as _send_notification

    return _send_notification(run_dir=run_dir, sink=sink, dry_run=dry_run)


def _build_verify_parser() -> argparse.ArgumentParser:
    from .release_verify import DEFAULT_REPOSITORY, REQUIRABLE

    parser = build_argument_parser(
        allow_abbrev=False,
        prog="auditex verify",
        description=(
            "Check downloaded Auditex release files against the SHA-256 list inside the signed release tag (in a git "
            "checkout) or this project's PEP 740 provenance; also SHA256SUMS and the CycloneDX SBOM. Read-only and "
            "offline unless --fetch-provenance is given. Exit 0 verified, 1 mismatch, 2 could not check or not "
            "authenticated."
        ),
    )
    parser.add_argument("target", help="A downloaded wheel or sdist, or the folder holding them.")
    parser.add_argument("--sums", help="SHA256SUMS file (default: SHA256SUMS next to the files).")
    parser.add_argument("--sbom", help="CycloneDX JSON SBOM (default: *.cdx.json or *sbom*.json next to the files).")
    parser.add_argument("--provenance", help="PEP 740 provenance or attestation file for a single target file.")
    parser.add_argument("--repo", help="Git checkout of Auditex for the tag check (default: the current folder).")
    parser.add_argument(
        "--allowed-signers",
        help="git allowed-signers file to trust for the tag instead of the built-in Auditex release key.",
    )
    parser.add_argument(
        "--fetch-provenance",
        action="store_true",
        help="Fetch PEP 740 provenance from PyPI's integrity API (network). Off by default.",
    )
    parser.add_argument(
        "--expect-repository",
        default=DEFAULT_REPOSITORY,
        help=f"GitHub repository the provenance must name (default: {DEFAULT_REPOSITORY}).",
    )
    parser.add_argument(
        "--require",
        action="append",
        choices=REQUIRABLE,
        default=[],
        help="Exit 2 unless this check is fully verified; repeatable. Each wheel and sdist must always be vouched for by the "
        "signed tag or a verified attestation.",
    )
    parser.add_argument("--json", action="store_true", help="Print the result as JSON.")
    return parser


def _build_probe_parser() -> argparse.ArgumentParser:
    parser = build_argument_parser(allow_abbrev=False, prog="auditex probe", description="Run live capability probes against a tenant.")
    subparsers = parser.add_subparsers(dest="probe_command", required=True)

    live = subparsers.add_parser("live", allow_abbrev=False, help="Run a live capability probe.")
    live.add_argument("--tenant-name", required=True, help="Label for the probe output folder.")
    live.add_argument("--tenant-id", default=None, help="Entra tenant ID.")
    live.add_argument("--auditor-profile", default="global-reader", help="Audit profile for escalation guidance.", choices=profile_choices())
    live.add_argument("--mode", default="app", choices=_probe_mode_choices(),
                      help="app probes the tenant as the reader app with its certificate; response is lab only.")
    selection = live.add_mutually_exclusive_group()
    selection.add_argument("--surface", default="all", help=(
        "Surface to probe, or comma-separated list; 'all' is a fixed list of common surfaces and leaves out windows365, "
        "which needs CloudPC.Read.All."))
    selection.add_argument("--collector-preset", default=None, choices=sorted(load_collector_presets()), help=(
        "Probe every collector of this preset, so that the probe tries what a run with the preset reads."))
    live.add_argument("--out", default="outputs/probes", help="Base output directory.")
    live.add_argument("--run-name", default=None, help="Optional probe run name.")
    live.add_argument("--since", default=None, help="Optional ISO8601 lower bound for time-windowed surfaces.")
    live.add_argument("--until", default=None, help="Optional ISO8601 upper bound for time-windowed surfaces.")
    live.add_argument("--top", type=int, default=5, help="Per-surface result limit for probe requests.")
    live.add_argument("--page-size", type=int, default=5, help="Per-request page size for probe requests.")
    live.add_argument("--client-id", default=None, help="The reader app's application (client) ID (else AZURE_CLIENT_ID).")
    live.add_argument("--certificate-path", default=None, metavar="FILE",
                      help="The reader app's certificate private key file (PEM or PFX, readable only by its owner).")
    live.add_argument("--certificate-thumbprint", default=None, metavar="SHA1",
                      help="SHA-1 thumbprint (40 hex characters) of the certificate on the app registration.")
    certificate_password = live.add_mutually_exclusive_group()
    certificate_password.add_argument("--certificate-password-env", default=None, metavar="NAME",
                                      help="Name of the environment variable that holds the key password.")
    certificate_password.add_argument("--certificate-password-file", default=None, metavar="FILE",
                                      help="File holding the key password, readable only by its owner.")
    live.add_argument("--authority", default="https://login.microsoftonline.com/", help="Identity authority URL.")
    live.add_argument("--graph-scope", default="https://graph.microsoft.com/.default", help="Graph scope.")
    live.add_argument("--allow-lab-response", action="store_true", help="Allow response readiness probes against configured lab tenants only.")
    live.add_argument(
        "--permission-hints",
        default="configs/collector-permissions.json",
        help="Collector permission matrix used to classify probe blockers.",
    )

    summarize = subparsers.add_parser("summarize", allow_abbrev=False, help="Summarize an existing probe run.")
    summarize.add_argument("run_dir", help="Probe run directory.")
    return parser


def _add_google_common_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--domain",
        default=None,
        help=(
            "Google Workspace primary domain, used as a label. It never filters users or groups (they are listed for the whole "
            "customer); the internal domain set comes from the Directory domains list."
        ),
    )
    parser.add_argument("--customer-id", default=None, help="Google Workspace customer ID. Defaults to my_customer at runtime.")
    parser.add_argument(
        "--subject",
        default=None,
        help=(
            "Admin subject to impersonate for domain-wide delegation. Gmail settings are read by acting as each user "
            "through the same delegation; Drive and Calendar evidence is this admin's view and is labelled subject_scoped: admin."
        ),
    )
    parser.add_argument("--service-account-key", default=None, help="Service account JSON key for domain-wide delegation.")
    parser.add_argument("--oauth-client", default=None, help="OAuth desktop client JSON for browser auth.")
    parser.add_argument("--token-cache", default=None, help="OAuth authorized-user token cache path.")


def _add_google_selection_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--auth", choices=("domain-delegation", "oauth"), default="domain-delegation")
    parser.add_argument("--collector-preset", default="core-security")
    parser.add_argument("--collectors", default=None)
    parser.add_argument("--exclude", default=None)
    parser.add_argument(
        "--top",
        type=int,
        default=None,
        help=(
            "Explicit per-list row limit for very large domains. By default every Google Workspace "
            "directory list is paged to its last row. "
            "A list cut by this limit is recorded as a coverage gap and the run is partial."
        ),
    )
    parser.add_argument("--page-size", type=_google_page_size, default=None,
                        help="Rows asked for in one page (default: the most each Google list takes).")
    parser.add_argument("--since", default=None)
    parser.add_argument("--until", default=None)


def _google_page_size(value: str) -> int:
    try:
        size = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"{value!r} is not a whole number") from exc
    if size < 1:
        raise argparse.ArgumentTypeError("page size must be at least 1")
    return size


def _google_user_limit(value: str) -> int:
    try:
        limit = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"{value!r} is not a whole number") from exc
    if limit < 1:
        raise argparse.ArgumentTypeError("the user limit must be at least 1")
    return limit


def _add_google_run_args(parser: argparse.ArgumentParser, *, offline: bool = True) -> None:
    _add_google_common_args(parser)
    _add_google_selection_args(parser)
    parser.add_argument("--tenant-name", default="google-workspace", help="Label for the output folder.")
    parser.add_argument("--out", default="outputs/google", help="Base output directory.")
    parser.add_argument("--run-name", default=None, help="Optional run name.")
    if offline:
        # The probe is always live, so it takes neither option (an ignored --offline would still contact Google).
        parser.add_argument("--offline", action="store_true")
        parser.add_argument("--sample", default="examples/google_workspace_sample.json")


def _google_positive_days(value: str) -> int:
    try:
        days = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"{value!r} is not a whole number of days") from exc
    if days < 1:
        raise argparse.ArgumentTypeError("days must be at least 1")
    return days


def _add_google_findings_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--waiver-file",
        default=None,
        help=(
            "JSON waiver file for accepted risk (same format as the Microsoft 365 run). Each waiver needs finding_id or rule_id; "
            "expired waivers are ignored. An invalid file stops the run before any API call."
        ),
    )
    parser.add_argument(
        "--stale-user-days",
        type=_google_positive_days,
        default=90,
        help="Days without a sign-in before an active account raises google.stale_user (default 90).",
    )
    parser.add_argument(
        "--stale-device-days",
        type=_google_positive_days,
        default=90,
        help=(
            "Days since a managed mobile or ChromeOS device last synced before it raises "
            "google.mobile_device_stale_sync or google.chromeos_device_stale_sync (default 90)."
        ),
    )
    parser.add_argument(
        "--breach-window-days",
        type=breach_window_days_arg,
        default=30,
        help=(
            "Days back from the run's as-of instant that the breach-sweep rules look (1 to 3650, default 30): how "
            "recent a credential, domain, rule or grant must be to count. Recorded in the run manifest, so a "
            "shorter window in a later run is never read as a fix. Not a secret."
        ),
    )


def _build_google_parser() -> argparse.ArgumentParser:
    parser = build_argument_parser(allow_abbrev=False, prog="auditex google", description="Run Google Workspace audit flows.")
    subparsers = parser.add_subparsers(dest="google_command", required=True)
    doctor = subparsers.add_parser("doctor", allow_abbrev=False, help="Inspect Google Workspace runtime readiness.")
    _add_google_common_args(doctor)
    _add_google_selection_args(doctor)
    doctor.add_argument("--json", action="store_true")
    probe = subparsers.add_parser("probe", allow_abbrev=False, help="Probe Google Workspace auth and dependency readiness.")
    _add_google_run_args(probe, offline=False)
    run = subparsers.add_parser("run", allow_abbrev=False, help="Run a Google Workspace audit.")
    _add_google_run_args(run)
    _add_google_findings_args(run)
    run.add_argument("--doh-endpoint", default=None, metavar="URL", help=(
        "DNS-over-HTTPS resolver for google_dns_posture, a plain https:// URL "
        "(else AUDITEX_DOH_ENDPOINT, else https://cloudflare-dns.com/dns-query)."))
    run.add_argument("--oauth-user-limit", type=_google_user_limit, default=None, metavar="N", help=(
        "Read the OAuth grants of at most N users, administrators and active users first (default 20000). The read "
        "takes one call per user; users left out are recorded as a coverage gap. --top does not change this limit."))
    run.add_argument("--as-of", type=parse_as_of, default=None, metavar="YYYY-MM-DD", help=AS_OF_HELP)
    return parser


def _google_config_from_args(args: argparse.Namespace) -> GoogleRunConfig:
    return GoogleRunConfig(
        tenant_name=getattr(args, "tenant_name", "google-workspace"),
        out=Path(getattr(args, "out", "outputs/google")),
        domain=args.domain,
        customer_id=args.customer_id,
        run_name=getattr(args, "run_name", None),
        auth=getattr(args, "auth", "domain-delegation"),
        subject=args.subject,
        service_account_key=Path(args.service_account_key).expanduser() if args.service_account_key else None,
        oauth_client=Path(args.oauth_client).expanduser() if args.oauth_client else None,
        token_cache=Path(args.token_cache).expanduser() if args.token_cache else None,
        collector_preset=getattr(args, "collector_preset", "core-security"),
        collectors=getattr(args, "collectors", None),
        exclude=getattr(args, "exclude", None),
        top=getattr(args, "top", None),
        page_size=getattr(args, "page_size", None),
        oauth_user_limit=getattr(args, "oauth_user_limit", None),
        since=getattr(args, "since", None),
        until=getattr(args, "until", None),
        offline=getattr(args, "offline", False),
        sample=Path(getattr(args, "sample", "examples/google_workspace_sample.json")),
        waiver_file=Path(args.waiver_file).expanduser() if getattr(args, "waiver_file", None) else None,
        stale_user_days=getattr(args, "stale_user_days", 90),
        stale_device_days=getattr(args, "stale_device_days", 90),
        breach_window_days=getattr(args, "breach_window_days", 30),
        doh_endpoint=getattr(args, "doh_endpoint", None),
    )


def _build_response_parser() -> argparse.ArgumentParser:
    parser = build_argument_parser(allow_abbrev=False, prog="auditex response", description="Run guarded response actions.")
    subparsers = parser.add_subparsers(dest="response_command", required=True)

    run = subparsers.add_parser("run", allow_abbrev=False, help="Plan or execute a guarded response action.")
    run.add_argument("--tenant-name", required=True, help="Label for the response output folder.")
    run.add_argument("--tenant-id", default=None, help="Entra tenant ID.")
    run.add_argument(
        "--auditor-profile",
        default="exchange-reader",
        choices=("exchange-reader", "app-readonly-full", "global-reader", "security-reader", "auto"),
        help="Response profile gate.",
    )
    run.add_argument("--action", choices=response_actions(), required=True, help="Response action to plan or execute.")
    run.add_argument("--target", default=None, help="Target recipient, user, or object depending on action.")
    run.add_argument("--intent", required=True, help="Explicit intent text for the response action.")
    run.add_argument("--since", default=None, help="Optional ISO8601 lower bound for time-windowed actions.")
    run.add_argument("--until", default=None, help="Optional ISO8601 upper bound for time-windowed actions.")
    run.add_argument("--out", default="outputs/response", help="Base output directory.")
    run.add_argument("--run-name", default=None, help="Optional run name.")
    run.add_argument("--execute", action="store_true", help="Execute the command plan instead of dry-running it.")
    run.add_argument("--allow-write", action="store_true", help="Allow destructive actions when a response action is classified as write-capable.")
    run.add_argument("--allow-lab-response", action="store_true", help="Allow the response plane for configured lab tenants only.")
    run.add_argument("--allow-adapter-override", action="store_true", help="Allow override of adapter name for response execution.")
    run.add_argument("--allow-command-override", action="store_true", help="Allow override of raw command text for response execution.")
    run.add_argument("--adapter-override", default=None, help="Override the adapter used for the response action.")
    run.add_argument("--command-override", default=None, help="Override the command template used for the response action.")

    subparsers.add_parser("list-actions", allow_abbrev=False, help="List available guarded response actions.")
    return parser


def _build_rules_parser() -> argparse.ArgumentParser:
    parser = build_argument_parser(allow_abbrev=False, prog="auditex rules", description="Inspect built-in Auditex rule packs.")
    subparsers = parser.add_subparsers(dest="rules_command", required=True)
    inventory = subparsers.add_parser("inventory", allow_abbrev=False, help="List rule inventory rows.")
    inventory.add_argument("--tag", default=None, help="Optional rule tag filter.")
    inventory.add_argument("--path-prefix", default=None, help="Optional path prefix filter.")
    inventory.add_argument("--platform", default=None, help="Optional platform filter.")
    inventory.add_argument("--product-family", default=None, help="Optional product family filter.")
    inventory.add_argument("--license-tier", default=None,
                           help="Optional license tier filter: rules that name the tier, and rules that apply to every tier.")
    inventory.add_argument("--audit-level", default=None, help="Optional audit level filter.")
    packs = subparsers.add_parser("packs", allow_abbrev=False, help="List rule packs by product area and framework.")
    packs.add_argument("--kind", choices=("area", "framework"), default=None, help="Optional pack kind filter.")
    return parser


def _build_setup_guide_parser() -> argparse.ArgumentParser:
    parser = build_argument_parser(
        allow_abbrev=False,
        prog="auditex setup-guide",
        description="Print tenant setup scopes, roles, admin steps, and verification commands.",
    )
    subparsers = parser.add_subparsers(dest="provider", required=True)

    google = subparsers.add_parser("google", allow_abbrev=False, help="Google Workspace setup guide.")
    google.add_argument("--auth", choices=("domain-delegation", "oauth"), default="domain-delegation")
    google.add_argument("--collector-preset", default="core-security")
    google.add_argument("--collectors", default=None)
    google.add_argument("--exclude", default=None)
    google.add_argument("--tenant-name", default="CLIENT-GOOGLE")
    google.add_argument("--domain", default="example.com")
    google.add_argument("--customer-id", default="my_customer")
    google.add_argument("--subject", default="admin@example.com")
    google.add_argument("--service-account-key", default="/path/to/service-account.json")
    google.add_argument("--oauth-client", default="/path/to/oauth-client.json")
    google.add_argument("--token-cache", default=None)
    google.add_argument("--format", choices=("json", "md"), default="md")
    google.add_argument("--output", default=None)

    m365 = subparsers.add_parser("m365", allow_abbrev=False, help="Microsoft 365 setup guide.")
    m365.add_argument("--collector-preset", default=None)
    m365.add_argument("--collectors", default=None)
    m365.add_argument("--exclude", default=None)
    m365.add_argument("--tenant-name", default="CLIENT")
    m365.add_argument("--tenant-id", default="<tenant-id-or-domain>")
    m365.add_argument("--auditor-profile", default="global-reader", choices=profile_choices())
    m365.add_argument("--plane", choices=("inventory", "full", "export"), default="full")
    m365.add_argument("--mode", choices=("app",), default="app",
                      help="Kept for old scripts: the guide is always for the reader app with a certificate.")
    m365.add_argument("--config", default="configs/collector-definitions.json")
    m365.add_argument("--permission-hints", default="configs/collector-permissions.json")
    m365.add_argument("--format", choices=("json", "md"), default="md")
    m365.add_argument("--output", default=None)
    return parser


def _build_compare_parser() -> argparse.ArgumentParser:
    parser = build_argument_parser(allow_abbrev=False, prog="auditex compare", description="Compare multiple completed run directories.")
    parser.add_argument("--run-dir", action="append", required=True, dest="run_dirs", help="Run directory to compare.")
    parser.add_argument("--allow-cross-tenant", action="store_true", help="Allow comparing runs from different tenants.")
    parser.add_argument("--classic", action="store_true", help="Use classic raw compare without noise suppression.")
    parser.add_argument(
        "--format",
        choices=("json", "md"),
        default="json",
        help="Output format: json (default) or md for a readable before/after summary.",
    )
    parser.add_argument(
        "--expect-manifest-sha256",
        action="append",
        default=[],
        metavar="RUN_DIR=DIGEST",
        help=_EXPECT_MANIFEST_HELP
        + " Repeat it, once per run: the run directory as given to --run-dir, then '=' and the digest. "
        "A run that fails it is unverified and no finding of a comparison with it is called resolved.",
    )
    return parser


def _build_report_parser() -> argparse.ArgumentParser:
    parser = build_argument_parser(allow_abbrev=False, prog="auditex report", description="Render reports from a completed run.")
    subparsers = parser.add_subparsers(dest="report_command", required=True)
    render = subparsers.add_parser("render", allow_abbrev=False, help="Render a report bundle in one format.")
    render.add_argument("run_dir", help="Completed run directory.")
    render.add_argument("--format", required=True, choices=REPORT_FORMAT_CHOICES)
    render.add_argument("--include-section", action="append", default=None)
    render.add_argument("--exclude-section", action="append", default=None)
    render.add_argument("--output", default=None)
    analyze = subparsers.add_parser("analyze", allow_abbrev=False, help="Analyze a saved run without tenant access.")
    analyze.add_argument("run_dir", help="Completed run directory.")
    api_calls = subparsers.add_parser("api-calls", allow_abbrev=False, help="Print the API call ledger for a completed run.")
    api_calls.add_argument("run_dir", help="Completed run directory.")
    api_calls.add_argument("--format", choices=("json", "md"), default="json")
    api_calls.add_argument("--output", default=None, help="Optional output file path.")
    permissions = subparsers.add_parser("permissions", allow_abbrev=False, help="Print required, observed, and missing permissions for a completed run.")
    permissions.add_argument("run_dir", help="Completed run directory.")
    permissions.add_argument("--format", choices=("json", "md"), default="json")
    permissions.add_argument("--output", default=None, help="Optional output file path.")
    proof = subparsers.add_parser("proof-table", allow_abbrev=False, help="Print finding-to-evidence proof rows for a completed run.")
    proof.add_argument("run_dir", help="Completed run directory.")
    proof.add_argument("--format", choices=("json", "md"), default="json")
    proof.add_argument("--output", default=None, help="Optional output file path.")
    ce_plus = subparsers.add_parser(
        "ce-plus", allow_abbrev=False,
        help="Print a CE+ practice run for a completed run: evidence observed and proof still needed per Cyber Essentials "
        "requirement, and what the CE+ assessor must witness. Not an assessment.",
    )
    ce_plus.add_argument("run_dir", help="Completed run directory.")
    ce_plus.add_argument("--format", choices=("json", "md", "html"), default="json")
    ce_plus.add_argument("--output", default=None, help="Optional output file path.")
    ce_plus.add_argument(
        "--as-of", type=parse_as_of, default=None, metavar="YYYY-MM-DD",
        help="Date to measure the evidence age against (YYYY-MM-DD); default today (UTC).",
    )
    handoff = subparsers.add_parser("handoff", allow_abbrev=False, help="Print enterprise customer handoff index for a completed run.")
    handoff.add_argument("run_dir", help="Completed run directory.")
    handoff.add_argument("--format", choices=("json", "md"), default="json")
    handoff.add_argument("--output", default=None, help="Optional output file path.")
    customer_pack = subparsers.add_parser("customer-pack", allow_abbrev=False, help="Write a customer handoff pack for a completed run.")
    customer_pack.add_argument("run_dir", help="Completed run directory.")
    customer_pack.add_argument("--output-dir", required=True, help="Directory where customer handoff files will be written.")
    verify_pack = subparsers.add_parser("verify-pack", allow_abbrev=False, help="Verify a customer handoff pack manifest and checksums.")
    verify_pack.add_argument("pack_dir", help="Customer handoff pack directory.")
    verify_pack.add_argument(
        "--expect-manifest-sha256",
        default=None,
        help="SHA-256 of the run's bundle-hashes.json, received separately (the handoff reports it as integrity.manifest_sha256).",
    )
    verify_pack.add_argument(
        "--expect-checksums-sha256",
        default=None,
        help="SHA-256 of the pack's checksums.sha256, received separately.",
    )
    verify_pack.add_argument(
        "--expect-pack-manifest-sha256",
        default=None,
        help="SHA-256 of the pack's pack-manifest.json, received separately.",
    )
    explorer = subparsers.add_parser(
        "explorer", allow_abbrev=False,
        help="Write a self-contained interactive HTML explorer for a completed run, optionally with earlier runs for before/after.",
    )
    explorer.add_argument("run_dir", help="Completed run directory (shown when the page opens).")
    explorer.add_argument(
        "--compare",
        action="append",
        default=[],
        metavar="PREVIOUS_RUN_DIR",
        help="Earlier run of the same tenant to embed for Before / after (repeatable; oldest is compared with newest).",
    )
    explorer.add_argument("--output", default=None, help="HTML file to write (default: <run-dir>/reports/explorer.html).")
    prepare_key_text = (
        "Create the private pseudonym key of a keyless run (made by 1.4.0 or earlier, copied without "
        "operator-inputs/, or sealed on storage without locking), so its pseudonyms stay stable across sessions. "
        "Prints created or present."
    )
    prepare_key = subparsers.add_parser("prepare-key", allow_abbrev=False, help=prepare_key_text,
                                        description=prepare_key_text)
    prepare_key.add_argument("run_dir", help="Completed run directory.")
    return parser


def _redact_report_content(content: str, format_name: str, run_dir: str | None) -> str:
    """The shareable redaction for report text that was rendered before it reached the emitter.

    JSON is redacted as structure (so key-based rules apply) and re-serialised the way the callers serialise it.
    Markdown arrives without its structure, so it is redacted as text with the full secret patterns (not the
    markup-safe subset): callers that hold the payload pass ``payload=`` and ``renderer=`` instead, and the
    structure is redacted before it is rendered.
    """
    context = context_for_run(run_dir) if run_dir else None
    if format_name == "json":
        try:
            parsed = json.loads(content)
        except ValueError:
            parsed = None
        if parsed is not None:
            content = json.dumps(redact_output(parsed, profile=PROFILE_SHAREABLE, context=context), indent=2) + "\n"
        else:
            content = redact_output(content, profile=PROFILE_SHAREABLE, context=context)
    else:
        content = redact_output(content, profile=PROFILE_SHAREABLE, context=context)
    if run_dir and context:
        assert_snapshot_stable(run_dir, context.snapshot)
    return content


def _redacted_report_payload(
    payload: Any, renderer: Callable[[Any], str] | None, format_name: str, run_dir: str | None,
    settle: Callable[[Any, Any], Any] | None = None,
) -> str:
    """Redact the payload as structure first, then render it; the markup-safe text pass only runs over the
    already redacted Markdown (it repeats the redaction, idempotently, and skips the inline secret pattern).
    Output made with a temporary key (a keyless run) says so: a top-level ``pseudonym_notice`` in JSON, a closing
    line in Markdown (``output_redaction.temporary_key_note``). ``settle(payload, redacted)`` lets one payload kind
    put back its own fixed field names (``ce_plus.restore_fixed_fields``); it never sees the rendered text."""
    context = context_for_run(run_dir) if run_dir else None
    safe = redact_output(payload, profile=PROFILE_SHAREABLE, context=context)
    if settle is not None:
        safe = settle(payload, safe)
    note = temporary_key_note(context) if context else ""
    if format_name in ("md", "html") and renderer is not None:
        content = redact_output(renderer(safe), profile=PROFILE_SHAREABLE, context=context, markup=True)
        if note and format_name == "md":
            content = content.rstrip("\n") + "\n\n" + note + "\n"
        elif note:
            # As reporting._with_temporary_key_notice places it for HTML: a paragraph before </body>.
            paragraph = f'<p class="pseudonym-key-note">{html.escape(note)}</p>\n'
            cut = content.rfind("</body>")
            content = content[:cut] + paragraph + content[cut:] if cut != -1 else content + paragraph
    else:
        if note and isinstance(safe, dict):
            safe = {**safe, "pseudonym_notice": note}
        content = json.dumps(safe, indent=2) + "\n"
    if run_dir and context:
        assert_snapshot_stable(run_dir, context.snapshot)
    return content


def _emit_report_payload(
    *,
    content: str | None = None,
    payload: Any = None,
    renderer: Callable[[Any], str] | None = None,
    format_name: str,
    output_path: str | None,
    run_dir: str | None = None,
    redact: bool = True,
    expected_snapshot: Snapshot | None = None,
    settle: Callable[[Any, Any], Any] | None = None,
) -> None:
    # Every report payload leaves through the output redaction boundary. Pass ``payload`` (and, for Markdown, a
    # ``renderer``) so it is redacted before it is rendered; ``content`` is for text that is already rendered.
    # Only the setup guide (the operator's own parameters, no tenant evidence) opts out with ``redact=False``.
    if payload is not None:
        content = _redacted_report_payload(payload, renderer, format_name, run_dir, settle)
    elif redact:
        content = _redact_report_content(content or "", format_name, run_dir)
    if expected_snapshot is not None:
        if run_dir is None:
            raise ValueError("A run directory is required for the expected snapshot")
        assert_snapshot_stable(run_dir, expected_snapshot)
    content = content or ""
    if not output_path:
        print(content, end="")
        return
    target = Path(output_path)
    # Report payloads hold tenant metadata: 0600 in a 0700 directory whatever the umask.
    write_private_text(target, content)
    print(json.dumps({"format": format_name, "output_path": str(target)}, indent=2))


def _emit_setup_guide(payload: dict[str, object], *, format_name: str, output_path: str | None) -> None:
    if format_name == "md":
        content = render_setup_guide_markdown(payload)
    else:
        content = json.dumps(payload, indent=2) + "\n"
    _emit_report_payload(content=content, format_name=format_name, output_path=output_path, redact=False)


def _build_export_parser() -> argparse.ArgumentParser:
    parser = build_argument_parser(allow_abbrev=False, prog="auditex export", description="List and run offline exporters.")
    subparsers = parser.add_subparsers(dest="export_command", required=True)
    subparsers.add_parser("list", allow_abbrev=False, help="List available exporters.")
    run = subparsers.add_parser("run", allow_abbrev=False, help="Run one exporter.")
    run.add_argument("exporter_name")
    run.add_argument("run_dir")
    run.add_argument("--include-section", action="append", default=None)
    run.add_argument("--exclude-section", action="append", default=None)
    run.add_argument("--output", default=None)
    return parser


def gate_findings(
    *, run_dir: str, fail_on: str, allow_partial: bool = False, expect_manifest_sha256: str | None = None
) -> dict[str, object]:
    from .gate import gate_findings as _gate_findings

    return _gate_findings(
        run_dir=run_dir, fail_on=fail_on, allow_partial=allow_partial, expect_manifest_sha256=expect_manifest_sha256
    )


def _build_assess_parser() -> argparse.ArgumentParser:
    parser = build_argument_parser(
        allow_abbrev=False,
        prog="auditex assess",
        description="Write the rule-only SCuBA assessment for a finished run; rows without a rule are not assessed.",
    )
    parser.add_argument("run_dir", help="Existing audit run directory.")
    parser.add_argument("--policies", help="Comma-separated SCuBA policy IDs; defaults to the shipped policy set.")
    parser.add_argument("--projection-max-items", type=int,
                        help="Projection budget: maximum items in each projected section, counted on the "
                             "projected object (defaults: 40 for Microsoft 365, 300000 for Google Workspace).")
    parser.add_argument("--projection-max-chars", type=int,
                        help="Projection budget: maximum canonical JSON characters in each projected section "
                             "(defaults: 12000 for Microsoft 365, 134217728 for Google Workspace).")
    parser.add_argument("--projection-scan-max-rows", type=int, default=250000,
                        help="Scan bound: most rows examined in one source read; beyond it the section is "
                             "withheld as oversize/scan_bound (default: 250000).")
    parser.add_argument("--projection-scan-max-bytes", type=int, default=268435456,
                        help="Scan bound: most bytes read for one source read (chunk lines, or a JSON file read "
                             "whole); beyond it the section is withheld as oversize/scan_bound (default: 268435456).")
    parser.add_argument("--projection-scan-max-chunks", type=int, default=10000,
                        help="Scan bound: most chunk files listed by one source read; beyond it the section is "
                             "withheld as oversize/scan_bound (default: 10000).")
    return parser


def _build_explain_parser() -> argparse.ArgumentParser:
    from .local_answer import DEFAULT_MODEL, MODELS

    parser = build_argument_parser(
        allow_abbrev=False,
        prog="auditex explain",
        description="Answer what is wrong (worst first) and what is right in a finished run. The value rules decide "
                    "every verdict and the order; a local model only chooses which checked sentences to show. The "
                    "first use downloads the model once; afterwards it runs offline. Without the local answer "
                    "runtime every item shows the fixed text.",
    )
    parser.add_argument("run_dir", help="A finished audit run directory (its rule assessment is written first when "
                                        "missing).")
    parser.add_argument("--model", choices=tuple(MODELS), default=DEFAULT_MODEL,
                        help=f"The local model (default: {DEFAULT_MODEL}; small or ministral3b suit 8 GB laptops).")
    return parser


def _build_run_explain_parser() -> argparse.ArgumentParser:
    from .local_answer import DEFAULT_MODEL, MODELS

    parser = build_argument_parser(allow_abbrev=False, add_help=False, prog="auditex run",
                                   description="Local answer options of auditex run.")
    parser.add_argument("--explain", action="store_true",
                        help="After the run, answer what is wrong and right with a local model (auditex explain).")
    parser.add_argument("--model", choices=tuple(MODELS), default=None,
                        help=f"The local model for --explain (default: {DEFAULT_MODEL}).")
    return parser


def _split_run_explain(argv: list[str]) -> tuple[list[str], str | None]:
    """The engine's arguments and the --explain model (None without --explain). Only the exact flags are taken;
    anything else, abbreviations included, goes to the engine parser, which refuses what it does not know."""
    parser = _build_run_explain_parser()
    known, rest = parser.parse_known_args(argv)
    if known.model is not None and not known.explain:
        parser.error_prevalidated("--model applies only with --explain")
    if not known.explain:
        return argv, None
    from .local_answer import DEFAULT_MODEL

    return rest, known.model or DEFAULT_MODEL


def _child_dirs(path: Path) -> set[str]:
    try:
        return {child.name for child in path.iterdir() if child.is_dir() and not child.is_symlink()}
    except OSError:
        return set()


def _engine_run_places(engine_argv: list[str]) -> tuple[list[Path], Path | None] | None:
    """Where the engine may write this run, read by the engine's own parser (the last of a repeated option wins):
    the base folders it may name under (``--out`` as the offline replay and as the live run take it) and the folder
    a live ``--resume-from`` completes into. None when the engine parser refuses the arguments (the engine reports
    that itself)."""
    import contextlib
    import io

    from azure_tenant_audit.cli import build_parser as build_engine_parser

    try:
        with contextlib.redirect_stderr(io.StringIO()):
            args, _ = build_engine_parser().parse_known_args(engine_argv)
    except SystemExit:
        return None
    out = str(getattr(args, "out", None) or "audit-output")
    resume = getattr(args, "resume_from", None)
    return [Path(out), Path(out).expanduser()], Path(resume).expanduser() if resume else None


def _manifest_marks(bases: list[Path], resume: Path | None) -> dict[str, tuple[Path, tuple[int, ...]]]:
    """Every run folder the engine may complete into, keyed by its real path, with the identity of its
    ``run-manifest.json`` (device, inode, size, modified and changed times); folders without a regular manifest
    are left out."""
    folders = [base / name for base in bases for name in sorted(_child_dirs(base))]
    if resume is not None and resume.is_dir() and not resume.is_symlink():
        folders.append(resume)
    marks: dict[str, tuple[Path, tuple[int, ...]]] = {}
    for folder in folders:
        try:
            info = (folder / "run-manifest.json").lstat()
        except OSError:
            continue
        if stat.S_ISREG(info.st_mode):
            marks.setdefault(os.path.realpath(folder), (folder, (info.st_dev, info.st_ino, info.st_size,
                                                                 info.st_mtime_ns, info.st_ctime_ns)))
    return marks


def _notice(text: str) -> None:
    """A progress or status line for the operator (stderr)."""
    print(text, file=sys.stderr, flush=True)


def _explain_run(run_dir: str, model: str, *, assess_first: bool) -> int:
    """Write the local answer into a finished run and print it; 2 when the run cannot be answered."""
    from .answer_digest import DigestError
    from .local_answer import AnswerNotSavedError, LocalAnswerError, explain_run

    try:
        if assess_first or not (Path(run_dir) / "model_assessment.json").exists():
            _notice("Writing the rule assessment first (auditex assess).")
            from .rule_assessment import assess_run

            assess_run(run_dir)
        answer = explain_run(run_dir, model, notice=_notice, progress=_notice)
    except AnswerNotSavedError as exc:
        print(exc.answer["text"], end="")
        _notice(f"auditex explain: {exc}")
        return 2
    except (DigestError, LocalAnswerError, OSError, ValueError, TypeError) as exc:
        _notice(f"auditex explain: {exc}")
        return 2
    print(answer["text"], end="")
    return 0


def _run_with_explain(argv: list[str]) -> int:
    """``auditex run``; with --explain, the run is answered afterwards. The answer never changes the run's exit
    status and a failed answer never loses the audit."""
    engine_argv, model = _split_run_explain(argv)
    if model is None:
        return tenant_audit_main(argv)
    if any(token in {"-h", "--help"} for token in engine_argv):
        try:
            return tenant_audit_main(engine_argv)
        finally:
            _build_run_explain_parser().print_help()
    places = _engine_run_places(engine_argv)
    before = _manifest_marks(*places) if places else {}
    code = tenant_audit_main(engine_argv)
    if code not in (0, 1):                    # 1 is a partial run: it still wrote a bundle
        return code
    # The run folder is the one whose manifest the engine wrote during this call: a new run's folder, or the folder
    # a resumed run completed, whatever names the arguments repeat.
    after = _manifest_marks(*places) if places else {}
    written = [folder for key, (folder, mark) in sorted(after.items()) if before.get(key, (None, None))[1] != mark]
    run_dir = written[0] if len(written) == 1 else None
    if run_dir is None:
        _notice("auditex run --explain: could not tell which run folder this run wrote; answer it with "
                "auditex explain <run folder>.")
        return code
    _explain_run(str(run_dir), model, assess_first=True)
    return code


def _build_assessment_parser() -> argparse.ArgumentParser:
    parser = build_argument_parser(
        allow_abbrev=False,
        prog="auditex assessment",
        description="Review external Microsoft assessment results locally without tenant access.",
    )
    commands = parser.add_subparsers(dest="assessment_command", required=True)
    commands.add_parser("sources", allow_abbrev=False, help="List supported formats and pinned integration references.")
    importer = commands.add_parser("import", allow_abbrev=False, help="Normalize an existing assessment JSON report.")
    importer.add_argument("--source", required=True, choices=("maester", "scubagear", "monkey365"))
    importer.add_argument("--input", required=True, help="Existing JSON report; kept unchanged.")
    importer.add_argument("--tenant-id", help="Bind reports without tenant metadata to an immutable tenant ID.")
    importer.add_argument("--output", help="Write JSON to a new file outside finalized run bundles.")
    comparison = commands.add_parser("compare", allow_abbrev=False, help="Compare normalized reports by explicit control IDs.")
    comparison.add_argument("--assessment", action="append", required=True, help="Normalized assessment JSON; repeat for each report.")
    comparison.add_argument("--tenant-id", help="Expected immutable tenant ID.")
    comparison.add_argument("--run-dir", help="Optional finalized Auditex run to include in the comparison.")
    comparison.add_argument("--output", help="Write JSON to a new file outside finalized run bundles.")
    return parser


def _emit_assessment(payload: dict[str, object], output: str | None) -> None:
    if output is None:
        print(json.dumps(payload, indent=2))
        return
    path = Path(output).expanduser().absolute()
    if any((parent / "run-manifest.json").exists() for parent in path.parents):
        raise ValueError("Assessment output must be outside finalized run bundles.")
    make_private_dirs(path.parent)
    data = (json.dumps(payload, indent=2) + "\n").encode("utf-8")
    with guard_session() as context, open_private_output(path, field="output", context=context, exclusive=True) as fd:
        with os.fdopen(os.dup(fd), "wb") as handle:
            handle.write(data)
    print(json.dumps({"output": str(path)}, indent=2))


_ALLOW_PARTIAL_HELP = (
    "Accept a run whose collectors did not all complete. Without it the gate fails closed on partial "
    "coverage; a run with no completed collector always fails."
)


_EXPECT_MANIFEST_HELP = (
    "SHA-256 of the run's bundle-hashes.json, received through a separate channel (shasum -a 256 <run>/bundle-hashes.json "
    "taken when the run was written). The hash manifest is unsigned and a bundle can be rewritten with it; a run whose "
    "manifest has another digest, or none, is blocked."
)


def _parse_expected_digests(
    parser: argparse.ArgumentParser, values: list[str], run_dirs: list[str]
) -> dict[str, str]:
    """``--expect-manifest-sha256`` values as ``{run directory as given: digest}``.

    A value is ``RUN_DIR=DIGEST``; a bare digest is accepted only when one run is named. A malformed digest, a
    run that is not part of the command and two digests for one run are usage errors (exit status 2), never
    a check that quietly does not run.
    """
    from azure_tenant_audit.bundle_integrity import normalize_digest

    resolved = {os.path.realpath(run_dir): run_dir for run_dir in run_dirs}
    expected: dict[str, str] = {}
    for value in values:
        path, separator, digest = value.rpartition("=")
        if not separator or not path:
            path, digest = "", value
        try:
            wanted = normalize_digest(digest)
        except ValueError:
            parser.error_prevalidated("--expect-manifest-sha256: expected a 64-character hexadecimal digest")
        if path:
            run_dir = resolved.get(os.path.realpath(path))
            if run_dir is None:
                parser.error_prevalidated("--expect-manifest-sha256: run is not one of the runs given")
        elif len(run_dirs) == 1:
            run_dir = run_dirs[0]
        else:
            parser.error_prevalidated("--expect-manifest-sha256: needs RUN_DIR=DIGEST when more than one run is given")
        if run_dir in expected and expected[run_dir] != wanted:
            parser.error_prevalidated("--expect-manifest-sha256: conflicting digests for one run")
        expected[run_dir] = wanted
    return expected


def _emit_gate_result(command: str, result: dict[str, object]) -> int:
    print(json.dumps(result, indent=2))
    for message in result.get("warnings") or []:
        print(f"warning: {message}", file=sys.stderr)
    if result.get("status") == "blocked":
        print(f"auditex {command}: blocked ({result.get('code')}): {result.get('reason')}", file=sys.stderr)
    return 0 if result["pass"] else 2


_GATE_RUN_LABELS = {"run-dir": "run", "baseline": "baseline run", "current": "current run"}
_GATE_RUN_CONDITIONS = {
    "absent": ("run_dir_missing", "{label} directory not found"),
    "no_manifest": ("missing_manifest", "{label} has no run-manifest.json"),
    "malformed_manifest": ("unreadable_manifest", "{label} run-manifest.json is unreadable or not a valid JSON object"),
}


def _gate_run_refusal(command: str, refusal: RunArgumentRefusal) -> int:
    """The gate's blocked JSON for a run argument the guard refused before the gate ran.

    The reason is fixed text naming only the side (no path, no file content).
    An ordinary condition keeps the gate's stable code; anything else is
    ``unsafe_input`` and keeps the guard's fixed refusal line on stderr.
    """
    label = _GATE_RUN_LABELS.get(refusal.argument, "run")
    ordinary = _GATE_RUN_CONDITIONS.get(refusal.condition or "")
    if ordinary is None:
        print(str(refusal), file=sys.stderr)
        code, reason = "unsafe_input", "{label} could not be admitted safely"
    else:
        code, reason = ordinary
    return _emit_gate_result(command, {"pass": False, "status": "blocked", "code": code, "reason": reason.format(label=label)})


def _build_gate_parser() -> argparse.ArgumentParser:
    parser = build_argument_parser(allow_abbrev=False, prog="auditex gate", description="Severity-threshold gate for CI / GitHub Action integration.")
    parser.add_argument("run_dir", help="Completed run directory.")
    parser.add_argument(
        "--fail-on",
        required=True,
        choices=("low", "medium", "high", "critical"),
        help="Minimum severity that triggers a non-zero exit code.",
    )
    parser.add_argument("--allow-partial", action="store_true", help=_ALLOW_PARTIAL_HELP)
    parser.add_argument(
        "--expect-manifest-sha256",
        action="append",
        default=[],
        metavar="DIGEST",
        help=_EXPECT_MANIFEST_HELP + " One digest, for the run being gated.",
    )
    return parser


def gate_drift(
    *,
    baseline_run_dir: str,
    current_run_dir: str,
    fail_on: str,
    allow_partial: bool = False,
    expect_baseline_manifest_sha256: str | None = None,
    expect_current_manifest_sha256: str | None = None,
) -> dict[str, object]:
    from .gate import gate_drift as _gate_drift

    return _gate_drift(
        baseline_run_dir=baseline_run_dir,
        current_run_dir=current_run_dir,
        fail_on=fail_on,
        allow_partial=allow_partial,
        expect_baseline_manifest_sha256=expect_baseline_manifest_sha256,
        expect_current_manifest_sha256=expect_current_manifest_sha256,
    )


def _build_gate_drift_parser() -> argparse.ArgumentParser:
    parser = build_argument_parser(
        allow_abbrev=False,
        prog="auditex gate-drift",
        description=(
            "Compare two finished runs. At or above the threshold the gate fails for a new open finding, an open finding "
            "whose severity rises, a risk accepted in the baseline that is no longer accepted, or an accepted or closed "
            "finding with an expired waiver. Findings from rules the baseline lacked count as newly assessed."
        ),
    )
    parser.add_argument("--baseline", required=True, help="Baseline run directory.")
    parser.add_argument("--current", required=True, help="Current run directory.")
    parser.add_argument(
        "--fail-on",
        required=True,
        choices=("low", "medium", "high", "critical"),
        help="Minimum severity that counts towards drift, including the selected level.",
    )
    parser.add_argument("--allow-partial", action="store_true", help=_ALLOW_PARTIAL_HELP)
    parser.add_argument(
        "--expect-manifest-sha256",
        action="append",
        default=[],
        metavar="RUN_DIR=DIGEST",
        help=_EXPECT_MANIFEST_HELP + " Repeat it, once per run: --baseline's directory or --current's, then '=' and the digest.",
    )
    return parser


def _build_notify_parser() -> argparse.ArgumentParser:
    parser = build_argument_parser(allow_abbrev=False, prog="auditex notify", description="Create or send post-run notifications.")
    subparsers = parser.add_subparsers(dest="notify_command", required=True)
    send = subparsers.add_parser("send", allow_abbrev=False, help="Build or send a notification from a run bundle.")
    send.add_argument("run_dir")
    send.add_argument("--sink", required=True, choices=("teams", "slack", "smtp", "jira", "github"))
    send.add_argument("--execute", action="store_true", help="Send instead of dry-run.")
    return parser


def _cli_size_refusal(function: Callable[[list[str] | None], int]) -> Callable[[list[str] | None], int]:
    """Let the CLI print a redaction refusal once, without a traceback containing paths.

    The size refusal keeps its own exit; any other refusal (a malformed, unreadable or changed normalised file) prints
    the error's fixed text, which names run-relative labels and reason classes only, and exits 2.
    """
    @wraps(function)
    def wrapped(argv: list[str] | None = None) -> int:
        try:
            return function(argv)
        except ContextIncompleteError as exc:
            if exc.size_limit:
                raise SystemExit(str(exc)) from None
            print(f"Shareable output refused: {exc}.", file=sys.stderr)
            return 2

    return wrapped


@_cli_size_refusal
@guarded_cli
def main(argv: list[str] | None = None) -> int:
    argv = list(argv if argv is not None else sys.argv[1:])
    if not argv:
        _build_root_parser().print_help()
        return 0
    if argv[0] in {"-h", "--help", "help"}:
        _build_root_parser().print_help()
        return 0
    if argv[0] == "--version":
        print(package_version_line())
        return 0
    if argv[0].startswith("-"):
        return tenant_audit_main(argv)
    if argv[0] == "setup":
        parser = build_argument_parser(allow_abbrev=False, prog="auditex setup", description="Bootstrap local Auditex prerequisites.")
        parser.add_argument("--mcp", action="store_true", help="Install optional MCP extras during bootstrap.")
        parser.add_argument("--exchange", action="store_true", help="Install optional Exchange adapter tooling.")
        parser.add_argument("--pwsh", action="store_true", help="Install optional PowerShell runtime.")
        args = parse_guarded(parser, argv[1:])
        setup_kwargs: dict[str, object] = {"with_mcp": args.mcp}
        if args.exchange:
            setup_kwargs["with_exchange"] = True
        if args.pwsh:
            setup_kwargs["with_pwsh"] = True
        return run_setup(**setup_kwargs)
    if argv[0] == "setup-guide":
        parser = _build_setup_guide_parser()
        args = parse_guarded(parser, argv[1:])
        try:
            payload = build_setup_guide(
                provider=args.provider,
                collector_preset=getattr(args, "collector_preset", None),
                collectors=getattr(args, "collectors", None),
                exclude=getattr(args, "exclude", None),
                auth=getattr(args, "auth", "domain-delegation"),
                tenant_name=getattr(args, "tenant_name", "CLIENT"),
                tenant_id=getattr(args, "tenant_id", "<tenant-id-or-domain>"),
                domain=getattr(args, "domain", "example.com"),
                customer_id=getattr(args, "customer_id", "my_customer"),
                subject=getattr(args, "subject", "admin@example.com"),
                service_account_key=getattr(args, "service_account_key", "/path/to/service-account.json"),
                oauth_client=getattr(args, "oauth_client", "/path/to/oauth-client.json"),
                token_cache=getattr(args, "token_cache", None),
                auditor_profile=getattr(args, "auditor_profile", "global-reader"),
                plane=getattr(args, "plane", "full"),
                config_path=getattr(args, "config", "configs/collector-definitions.json"),
                permission_hints_path=getattr(args, "permission_hints", "configs/collector-permissions.json"),
            )
        except FileNotFoundError as exc:
            parser.error_prevalidated(str(exc))
        except ValueError as exc:
            parser.error_prevalidated(str(exc))
        _emit_setup_guide(payload, format_name=args.format, output_path=args.output)
        return 0
    if argv[0] == "doctor":
        parser = build_argument_parser(allow_abbrev=False, prog="auditex doctor", description="Inspect local tool and auth readiness.")
        parser.add_argument("--json", action="store_true", help="Print JSON report.")
        args = parse_guarded(parser, argv[1:])
        return print_doctor_report(json_output=args.json)
    if argv[0] == "assessment":
        from .assessment_review import compare_external_assessments
        from .assessment_sources import list_assessment_sources
        from .external_assessments import import_assessment

        parser = _build_assessment_parser()
        args = parse_guarded(parser, argv[1:])
        try:
            if args.assessment_command == "sources":
                print(json.dumps(list_assessment_sources(), indent=2))
            elif args.assessment_command == "import":
                payload = import_assessment(args.source, args.input, tenant_id=args.tenant_id)
                _emit_assessment(payload, args.output)
            else:
                payload = compare_external_assessments(
                    args.assessment,
                    expected_tenant_id=args.tenant_id,
                    run_dir=args.run_dir,
                )
                _emit_assessment(payload, args.output)
        except (OSError, ValueError) as exc:
            print(f"Assessment review failed: {exc}", file=sys.stderr)
            return 2
        return 0
    if argv[0] == "assess":
        args = parse_guarded(_build_assess_parser(), argv[1:])
        try:
            from .rule_assessment import assess_run

            payload = assess_run(args.run_dir,
                                 policies=[pid.strip() for pid in args.policies.split(",")] if args.policies is not None else None,
                                 projection_max_items=args.projection_max_items,
                                 projection_max_chars=args.projection_max_chars,
                                 projection_scan_max_rows=args.projection_scan_max_rows,
                                 projection_scan_max_bytes=args.projection_scan_max_bytes,
                                 projection_scan_max_chunks=args.projection_scan_max_chunks)
            _emit_assessment(payload, None)
        except (OSError, ValueError, TypeError) as exc:
            print(f"Assessment failed: {exc}", file=sys.stderr)
            return 2
        return 0
    if argv[0] == "explain":
        args = parse_guarded(_build_explain_parser(), argv[1:])
        return _explain_run(args.run_dir, args.model, assess_first=False)
    if argv[0] == "demo":
        from .demo import main as demo_main

        return demo_main(argv[1:])
    if argv[0] == "guided-run":
        parser = build_guided_parser()
        _refuse_removed_auth_flag(parser, argv[1:])
        args = parse_guarded(parser, argv[1:])
        return run_guided(args)
    if argv[0] == "rules":
        parser = _build_rules_parser()
        args = parse_guarded(parser, argv[1:])
        if args.rules_command == "inventory":
            filters: dict[str, object] = {}
            if args.tag is not None:
                filters["tag"] = args.tag
            if args.path_prefix is not None:
                filters["path_prefix"] = args.path_prefix
            if args.platform is not None:
                filters["platform"] = args.platform
            if args.product_family is not None:
                filters["product_family"] = args.product_family
            if args.license_tier is not None:
                filters["license_tier"] = args.license_tier
            if args.audit_level is not None:
                filters["audit_level"] = args.audit_level
            try:
                rows = sorted(
                    list_rule_inventory(**filters),
                    key=lambda item: item.get("name", ""),
                )
            except ValueError as exc:
                print(f"auditex rules inventory: {exc}", file=sys.stderr)
                return 2
            print(json.dumps({"count": len(rows), "rules": rows}, indent=2))
            return 0
        if args.rules_command == "packs":
            pack_rows = [row for row in list_rule_packs() if args.kind is None or row.get("kind") == args.kind]
            print(json.dumps({"count": len(pack_rows), "packs": pack_rows}, indent=2))
            return 0
        return 2
    if argv[0] == "compare":
        parser = _build_compare_parser()
        args = parse_guarded(parser, argv[1:])
        expected_digests = _parse_expected_digests(parser, args.expect_manifest_sha256, args.run_dirs)
        result = compare_runs(
            args.run_dirs,
            allow_cross_tenant=args.allow_cross_tenant,
            classic=args.classic,
            **({"expect_manifest_sha256": expected_digests} if expected_digests else {}),
        )
        if args.format == "md":
            from .compare import render_compare_markdown

            print(render_compare_markdown(result))
        else:
            print(json.dumps(result, indent=2))
        _announce_blocked("compare", result.get("baseline_diff"))
        pairs = result.get("adjacent_diffs") or []
        for position, pair in enumerate(pairs if len(pairs) > 1 else [], start=1):
            if isinstance(pair, dict) and pair.get("status") == "blocked":
                print(f"auditex compare: runs {position} and {position + 1} in time order were not compared: "
                      f"{pair.get('reason') or 'no reason recorded'}.", file=sys.stderr)
        return 0
    if argv[0] == "report":
        parser = _build_report_parser()
        args = parse_guarded(parser, argv[1:])
        if args.report_command == "prepare-key":
            # The only command besides collection that writes a pseudonym key; refusals exit 2 through guarded_cli.
            from azure_tenant_audit.guarded_io import guard_session
            from azure_tenant_audit.output_redaction import (
                new_pseudonym_key,
                read_pseudonym_key,
            )

            with guard_session() as context:
                created = False
                if read_pseudonym_key(args.run_dir) is None:
                    _, created = context.create_pseudonym_key(args.run_dir, new_pseudonym_key())
            print("created" if created else "present")
            return 0
        if args.report_command in {"analyze", "api-calls", "permissions", "proof-table", "ce-plus", "handoff"}:
            before = snapshot_run(args.run_dir)
        if args.report_command == "analyze":
            _emit_report_payload(
                payload=analyze_report(args.run_dir), renderer=None, format_name="json", output_path=None,
                run_dir=args.run_dir, expected_snapshot=before,
            )
            return 0
        if args.report_command == "api-calls":
            from .reporting import render_api_call_inventory_markdown

            _emit_report_payload(
                payload=api_call_inventory(args.run_dir), renderer=render_api_call_inventory_markdown, format_name=args.format, output_path=args.output,
                run_dir=args.run_dir, expected_snapshot=before,
            )
            return 0
        if args.report_command == "permissions":
            from .reporting import render_permissions_ledger_markdown

            _emit_report_payload(
                payload=permissions_ledger(args.run_dir), renderer=render_permissions_ledger_markdown, format_name=args.format, output_path=args.output,
                run_dir=args.run_dir, expected_snapshot=before,
            )
            return 0
        if args.report_command == "proof-table":
            from .reporting import render_proof_table_markdown

            _emit_report_payload(
                payload=proof_table(args.run_dir), renderer=render_proof_table_markdown, format_name=args.format, output_path=args.output,
                run_dir=args.run_dir, expected_snapshot=before,
            )
            return 0
        if args.report_command == "ce-plus":
            from .ce_plus import restore_fixed_fields
            from .reporting import render_ce_plus_html, render_ce_plus_markdown

            _emit_report_payload(
                payload=ce_plus_practice_run(args.run_dir, args.as_of),
                renderer=render_ce_plus_html if args.format == "html" else render_ce_plus_markdown,
                format_name=args.format, output_path=args.output, run_dir=args.run_dir, expected_snapshot=before,
                settle=restore_fixed_fields,
            )
            return 0
        if args.report_command == "handoff":
            from .reporting import render_enterprise_handoff_markdown

            _emit_report_payload(
                payload=enterprise_handoff(args.run_dir), renderer=render_enterprise_handoff_markdown, format_name=args.format, output_path=args.output,
                run_dir=args.run_dir, expected_snapshot=before,
            )
            return 0
        if args.report_command == "customer-pack":
            from .reporting import BundleIntegrityError, PackOutputError

            try:
                print(json.dumps(write_customer_pack(args.run_dir, args.output_dir), indent=2))
            except (BundleIntegrityError, PackOutputError) as exc:
                print(f"auditex report customer-pack: {exc}", file=sys.stderr)
                return 2
            return 0
        if args.report_command == "explorer":
            from .explorer import ExplorerCompareError, write_explorer

            output = Path(args.output) if args.output else Path(args.run_dir) / "reports" / "explorer.html"
            try:
                print(write_explorer([args.run_dir, *args.compare], output))
            except ExplorerCompareError as exc:
                print(f"auditex report explorer: {exc}", file=sys.stderr)
                return 2
            return 0
        if args.report_command == "verify-pack":
            from azure_tenant_audit.bundle_integrity import normalize_digest

            for name in ("expect_manifest_sha256", "expect_checksums_sha256", "expect_pack_manifest_sha256"):
                if getattr(args, name) is not None:  # an empty value is a digest that did not arrive, not "none given"
                    try:
                        normalize_digest(getattr(args, name))
                    except ValueError:
                        parser.error_prevalidated(
                            f"--{name.replace('_', '-')}: expected a 64-character hexadecimal digest")
            result = verify_customer_pack(
                args.pack_dir,
                expect_manifest_sha256=args.expect_manifest_sha256,
                expect_checksums_sha256=args.expect_checksums_sha256,
                expect_pack_manifest_sha256=args.expect_pack_manifest_sha256,
            )
            print(json.dumps(result, indent=2))
            return 0 if result.get("valid") else 1
        if args.report_command != "render":
            return 2
        from .reporting import FindingsUnavailableError, UnknownReportSectionError

        try:
            rendered = render_report(
                run_dir=args.run_dir,
                format_name=args.format,
                include_sections=args.include_section,
                exclude_sections=args.exclude_section,
                output_path=args.output,
            )
        except (FindingsUnavailableError, UnknownReportSectionError) as exc:
            print(f"auditex report render: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(rendered, indent=2))
        if "findings" in (rendered.get("sections") or []):
            _warn_findings_unavailable("report render", args.run_dir)
        _announce_written_report("report render", rendered, profile=PROFILE_LOCAL, format_name=args.format)
        return 0
    if argv[0] == "export":
        parser = _build_export_parser()
        args = parse_guarded(parser, argv[1:])
        if args.export_command == "list":
            print(json.dumps({"exporters": list_exporters()}, indent=2))
            return 0
        if args.export_command == "run":
            from .exporters import UnknownExporterError
            from .reporting import FindingsUnavailableError, UnknownReportSectionError

            try:
                exported = run_exporter(
                    name=args.exporter_name,
                    run_dir=args.run_dir,
                    include_sections=args.include_section,
                    exclude_sections=args.exclude_section,
                    output_path=args.output,
                )
            except (FindingsUnavailableError, UnknownReportSectionError) as exc:
                print(f"auditex export run: {exc}", file=sys.stderr)
                return 2
            except UnknownExporterError as exc:
                print(f"auditex export run: unknown exporter {exc.exporter_name!r}. "
                      "List the exporters with: auditex export list", file=sys.stderr)
                return 2
            print(json.dumps(exported, indent=2))
            from .exporters import BUILTIN_EXPORTERS

            if args.exporter_name in BUILTIN_EXPORTERS:
                include, exclude = args.include_section or [], args.exclude_section or []
                kept = ["findings"] if ("findings" in include or not include) and "findings" not in exclude else []
                _announce_written_report("export run", {**exported, "sections": kept}, profile=PROFILE_SHAREABLE,
                                         format_name=args.exporter_name)
                if kept:
                    _warn_findings_unavailable("export run", args.run_dir)
            return 0
        return 2
    if argv[0] == "notify":
        parser = _build_notify_parser()
        args = parse_guarded(parser, argv[1:])
        if args.notify_command != "send":
            return 2
        result = send_notification(run_dir=args.run_dir, sink=args.sink, dry_run=not args.execute)
        print(json.dumps(result, indent=2))
        return 0 if not args.execute or result["status"] in {"sent", "commented", "deduped"} else 1
    if argv[0] == "auth":
        print(AUTH_REMOVED_MESSAGE, file=sys.stderr)
        return 2
    if argv[0] == "google":
        parser = _build_google_parser()
        if len(argv) > 1 and argv[1] == "probe":
            offline_flag = next((token.split("=", 1)[0] for token in argv[2:]
                                 if token.split("=", 1)[0] in {"--offline", "--sample"}), None)
            if offline_flag is not None:
                parser.error_prevalidated(f"{offline_flag} applies only to google run: google probe always contacts "
                                          "Google with the credentials given")
        args = parse_guarded(parser, argv[1:])
        if getattr(args, "as_of", None) is not None and not args.offline:
            parser.error_prevalidated("--as-of applies only to offline runs (--offline)")
        cfg = _google_config_from_args(args)
        if args.google_command == "doctor":
            payload = google_doctor(cfg)
            if args.json:
                print(json.dumps(payload, indent=2))
            else:
                deps = payload["dependencies"]
                auth = payload.get("auth") or {}
                print(f"Google Workspace dependencies: {'ok' if deps['available'] else 'blocked'}")
                if auth.get("scopes_csv"):
                    print(f"OAuth scopes: {auth['scopes_csv']}")
                if deps.get("install_hint"):
                    print(deps["install_hint"])
                readiness = payload.get("live_readiness") or {}
                if readiness:
                    print(f"Live readiness: {readiness.get('trust_level', 'unknown')}")
                    cannot_trust = readiness.get("cannot_trust") or []
                    if cannot_trust:
                        print("Cannot trust until probe/run succeeds: " + ", ".join(str(item) for item in cannot_trust))
            return 0 if payload["dependencies"]["available"] else 2
        if args.google_command == "probe":
            return run_google_probe(cfg, command_line=["auditex", *argv])
        if args.google_command == "run":
            if cfg.offline:
                return run_google_offline(
                    sample_path=cfg.sample or Path("examples/google_workspace_sample.json"),
                    out=cfg.out,
                    tenant_name=cfg.tenant_name,
                    run_name=cfg.run_name,
                    domain=cfg.domain,
                    customer_id=cfg.customer_id,
                    waiver_file=cfg.waiver_file,
                    stale_user_days=cfg.stale_user_days,
                    stale_device_days=cfg.stale_device_days,
                    breach_window_days=cfg.breach_window_days,
                    as_of=args.as_of,
                )
            return run_google_live(cfg, command_line=["auditex", *argv])
        return 2
    if argv[0] == "verify":
        from .release_verify import render_text, verify_release

        parser = _build_verify_parser()
        args = parse_guarded(parser, argv[1:])
        if args.provenance is not None and Path(args.target).is_dir():
            parser.error_prevalidated("--provenance needs a single wheel or sdist as the target, not a folder")
        if args.provenance is not None and args.fetch_provenance:
            parser.error_prevalidated("--provenance and --fetch-provenance cannot be combined: --fetch-provenance "
                                      "checks PyPI's copy, never a local file")
        result = verify_release(
            args.target,
            sums=args.sums,
            sbom=args.sbom,
            provenance=args.provenance,
            repo=args.repo,
            allowed_signers=args.allowed_signers,
            fetch_provenance=args.fetch_provenance,
            expected_repository=args.expect_repository,
            require=args.require,
        )
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            sys.stdout.write(render_text(result))
        return int(result["exit_code"])
    if argv[0] == "gate":
        parser = _build_gate_parser()
        try:
            args = parse_guarded(parser, argv[1:])
        except RunArgumentRefusal as refusal:
            return _gate_run_refusal("gate", refusal)
        expected = _parse_expected_digests(parser, args.expect_manifest_sha256, [args.run_dir])
        return _emit_gate_result(
            "gate",
            gate_findings(
                run_dir=args.run_dir,
                fail_on=args.fail_on,
                allow_partial=args.allow_partial,
                expect_manifest_sha256=expected.get(args.run_dir),
            ),
        )
    if argv[0] == "gate-drift":
        parser = _build_gate_drift_parser()
        try:
            args = parse_guarded(parser, argv[1:])
        except RunArgumentRefusal as refusal:
            return _gate_run_refusal("gate-drift", refusal)
        expected = _parse_expected_digests(parser, args.expect_manifest_sha256, [args.baseline, args.current])
        return _emit_gate_result(
            "gate-drift",
            gate_drift(
                baseline_run_dir=args.baseline,
                current_run_dir=args.current,
                fail_on=args.fail_on,
                allow_partial=args.allow_partial,
                expect_baseline_manifest_sha256=expected.get(args.baseline),
                expect_current_manifest_sha256=expected.get(args.current),
            ),
        )
    if argv[0] == "run":
        return _run_with_explain(argv[1:])
    if argv[0] in {"summarize", "blockers", "diff"} and len(argv) == 2 and argv[1] in {"-h", "--help"}:
        parse_guarded(_build_root_parser(), argv)
        return 0
    if argv[0] == "summarize":
        if len(argv) != 2:
            print("usage: auditex summarize <run-dir>", file=sys.stderr)
            return 2
        from azure_tenant_audit.guarded_io import current_context
        current_context().bind_run(argv[1])
        print(json.dumps(summarize_run(argv[1]), indent=2))
        return 0
    if argv[0] == "blockers":
        if len(argv) != 2:
            print("usage: auditex blockers <run-dir>", file=sys.stderr)
            return 2
        from azure_tenant_audit.guarded_io import current_context
        current_context().bind_run(argv[1])
        print(json.dumps(list_blockers(argv[1]), indent=2))
        return 0
    if argv[0] == "diff":
        if len(argv) != 3:
            print("usage: auditex diff <run-a> <run-b>", file=sys.stderr)
            return 2
        from azure_tenant_audit.guarded_io import current_context
        context = current_context()
        context.bind_run(argv[1])
        context.bind_run(argv[2])
        from azure_tenant_audit.diffing import admit_run_files

        from .compare import diff_two_runs

        # The engine diff's guarded loaders open every file it reads and refuse an unsafe one (exit 2) before a gate
        # could block the pair unread; nothing is compared there. The printed diff then goes through compare's tenant
        # gate, bundle verification and reassessment check (R054), comparing the pair once; a blocked pair, including
        # one whose regular evidence is malformed, exits 1.
        for run_dir in argv[1:3]:
            admit_run_files(run_dir)
        result = diff_two_runs(argv[1], argv[2])
        print(json.dumps(result, indent=2))
        _announce_blocked("diff", result)
        return 1 if result.get("status") == "blocked" else 0
    if argv[0] == "probe":
        parser = _build_probe_parser()
        _refuse_removed_auth_flag(parser, argv[1:])
        args = parse_guarded(parser, argv[1:])
        if args.probe_command == "summarize":
            print(json.dumps(summarize_run(args.run_dir), indent=2))
            return 0
        if args.probe_command != "live":
            return 2
        if args.mode == "app":
            # Same fallback as `auditex run`: the tenant and the reader app's client ID may come from the environment.
            args.tenant_id = args.tenant_id or os.environ.get("AZURE_TENANT_ID")
            args.client_id = args.client_id or os.environ.get("AZURE_CLIENT_ID")
        surface = args.surface
        if args.collector_preset:
            names = [] if args.mode == "response" else preset_collectors(args.collector_preset)
            if not names:
                why = ("cannot be used with --mode response, which probes no collector" if args.mode == "response"
                       else f"selects no collector: {args.collector_preset}")
                print(f"auditex probe: --collector-preset {why}.", file=sys.stderr)
                return 2
            surface = ",".join(names)
        cfg = ProbeConfig(
            tenant_name=args.tenant_name,
            output_dir=Path(args.out),
            tenant_id=args.tenant_id,
            auditor_profile=args.auditor_profile,
            mode=args.mode,
            surface=surface,
            run_name=args.run_name,
            since=args.since,
            until=args.until,
            top=args.top,
            page_size=args.page_size,
            client_id=args.client_id,
            certificate_path=args.certificate_path,
            certificate_thumbprint=args.certificate_thumbprint,
            certificate_password_env=args.certificate_password_env,
            certificate_password_file=args.certificate_password_file,
            authority=args.authority,
            graph_scope=args.graph_scope,
            allow_lab_response=args.allow_lab_response,
            permission_hints_path=Path(args.permission_hints),
        )
        return run_live_probe(cfg)
    if argv[0] == "response":
        if not response_enabled():
            print(response_disabled_message(), file=sys.stderr)
            return 2
        parser = _build_response_parser()
        args = parse_guarded(parser, argv[1:])
        if args.response_command == "list-actions":
            print(json.dumps({"actions": response_actions()}, indent=2))
            return 0
        if args.response_command != "run":
            return 2
        cfg = ResponseConfig(
            tenant_name=args.tenant_name,
            out_dir=Path(args.out),
            action=args.action,
            tenant_id=args.tenant_id,
            target=args.target,
            intent=args.intent,
            since=args.since,
            until=args.until,
            auditor_profile=args.auditor_profile,
            run_name=args.run_name,
            execute=args.execute,
            allow_write=args.allow_write,
            allow_lab_response=args.allow_lab_response,
            adapter_override=args.adapter_override,
            command_override=args.command_override,
            allow_adapter_override=args.allow_adapter_override,
            allow_command_override=args.allow_command_override,
        )
        return run_response(cfg, command_line=argv)
    # The word is not repeated: a mistyped line can carry a secret.
    print("auditex: unknown command; run auditex --help for the list", file=sys.stderr)
    return 2
