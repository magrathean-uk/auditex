from __future__ import annotations

import argparse
import json
import os
import platform
import shlex
import stat
import sys
import time
from pathlib import Path
from typing import Any

from azure_tenant_audit import cli as tenant_cli
from azure_tenant_audit.output_redaction import PROFILE_LOCAL
from azure_tenant_audit.presets import load_collector_presets, preset_collectors
from azure_tenant_audit.profiles import get_profile, profile_choices
from azure_tenant_audit.secret_hygiene import build_argument_parser, redact_output

from .bootstrap import build_doctor_report, is_source_checkout, run_setup
from .operator_flow import flow_choices, flow_plan
from .run_bundle import no_blockers_recorded

REPORT_FORMAT_CHOICES = ("json", "md", "csv", "html", "sarif", "oscal")
# Where the tenant administrator finds every permission, role and setting the reader app needs (DEC-107).
READER_APP_GUIDE = "docs/guides/reader-app-permissions.md"
# Collectors that run through PowerShell 7 and ExchangeOnlineManagement; only these need the Exchange tools.
POWERSHELL_COLLECTORS = frozenset({"exchange_policy", "targeted_users_coverage"})


def _read_prompt(prompt: str) -> str:
    from azure_tenant_audit.guarded_io import read_guarded_stdin
    print(prompt, end="", flush=True)
    return read_guarded_stdin(line=True)


def _prompt(label: str, default: str | None = None) -> str:
    suffix = f" [{default}]" if default else ""
    value = _read_prompt(f"{label}{suffix}: ").strip()
    return value or (default or "")


def _confirm(label: str, default: bool = True) -> bool:
    default_hint = "Y/n" if default else "y/N"
    value = _read_prompt(f"{label} [{default_hint}]: ").strip().lower()
    if not value:
        return default
    return value in {"y", "yes"}


class ProgressRenderer:
    def __init__(self) -> None:
        self.collector_total = 0
        self.collector_done = 0
        # What the run reported, so the closing block can say retried, skipped and resumed work apart.
        self.retries = 0
        self.skipped: list[str] = []
        self.resumed: list[str] = []
        self.failed: list[str] = []
        self.aborted: str | None = None
        self.finished: dict[str, Any] | None = None

    def __call__(self, payload: dict[str, Any]) -> None:
        event = payload.get("event")
        details = payload.get("details") or {}
        if event == "preflight.started":
            print("Preflight: checking collector access")
            return
        if event == "preflight.collector.started":
            print(f"Preflight: {details.get('collector')}")
            return
        if event == "preflight.completed":
            print(
                "Preflight: "
                f"run {details.get('run_count', 0)}, "
                f"skip {details.get('skip_count', 0)}"
            )
            return
        if event == "run.started":
            self.collector_total = len(details.get("collectors") or [])
            self.collector_done = 0
            print(f"Run start: {self.collector_total} collectors")
            return
        if event == "collector.started":
            print(f"[{self.collector_done + 1}/{self.collector_total}] {details.get('collector')}")
            return
        if event == "collector.finished":
            self.collector_done += 1
            print(
                f"  {details.get('collector')}: "
                f"{details.get('status')} "
                f"items={details.get('item_count', 0)}"
            )
            return
        if event == "collector.failed":
            self.collector_done += 1
            self.failed.append(str(details.get("collector")))
            print(f"  {details.get('collector')}: failed")
            return
        if event == "collector.skipped":
            self.skipped.append(str(details.get("collector")))
            reason = f" ({details.get('reason')})" if details.get("reason") else ""
            print(f"  {details.get('collector')}: skipped{reason}")
            return
        if event == "collector.resumed":
            self.resumed.append(str(details.get("collector")))
            print(f"  {details.get('collector')}: carried forward from an earlier session, not collected again")
            return
        if event == "graph.request.retry":
            self.retries += 1
            print(
                "  wait: "
                f"{details.get('reason') or 'retry'} "
                f"{details.get('backoff_seconds', details.get('retry_after_sec', 0))}s"
            )
            return
        if event == "graph.request.throttle_wait":
            print(f"  wait: throttled {round(float(details.get('wait_seconds') or 0))}s")
            return
        if event == "run.diagnostics.generated":
            print(f"Diagnostics: {details.get('count', 0)}")
            return
        if event == "run.aborted":
            self.aborted = str(payload.get("message") or "the run was aborted")
            print(f"Run aborted: {self.aborted}")
            return
        if event == "run.completed":
            self.finished = dict(details)
            # The engine wrote a bundle; whether it is a good one is stated in the closing block, not here.
            print("Bundle written (the outcome follows)")


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _outcome_word(rc: int, manifest: dict[str, Any] | None, renderer: ProgressRenderer | None) -> str:
    """One word for how the run ended. Only the recorded status can say COMPLETE; elapsed time never does."""
    manifest = manifest or {}
    if renderer is not None and renderer.aborted:
        return "ABORTED"
    if rc not in (0, 1):
        return "FAILED" if manifest else "ABORTED"
    if manifest.get("contract_status") == "invalid":
        return "INVALID"
    status = manifest.get("overall_status")
    if status == "partial" or rc == 1:
        return "PARTIAL"
    if status == "ok" and rc == 0:
        return "FINISHED WITH GAPS" if manifest.get("coverage_gaps") else "COMPLETE"
    return "STATUS NOT RECORDED"


def _report_command(folder: str, fmt: str) -> str:
    return f"auditex report render {shlex.quote(folder)} --format {shlex.quote(fmt)}"


def _closing_block(
    *, rc: int, duration: float, renderer: ProgressRenderer | None, folder: Path | None, out_dir: Path,
    report_format: str | None, report_path: str | None, report_error: str | None, ambiguous: bool,
) -> list[str]:
    """The final human receipt: outcome, coverage, contract, blockers, run id, report file, next action."""
    manifest = _read_json(folder / "run-manifest.json") if folder else None
    manifest = manifest if isinstance(manifest, dict) else None
    word = _outcome_word(rc, manifest, renderer)
    code = "" if rc == 130 and renderer is not None and renderer.aborted else f" (exit code {rc})"
    lines = ["", f"Outcome: {word}{code}"]
    if renderer is not None and renderer.aborted:
        lines.append(f"  Reason: {_one_line(renderer.aborted)}")
    if manifest is None:
        lines.append("Coverage: not recorded" + ("" if folder else " (no run folder identified)"))
        lines.append("Contract: not recorded")
        lines.append("Blockers: not recorded")
        lines.append("Run ID: not recorded")
    else:
        gaps = manifest.get("coverage_gaps")
        status = manifest.get("overall_status")
        gap_text = f", {len(gaps)} gap{'' if len(gaps) == 1 else 's'}" if isinstance(gaps, list) else ""
        coverage = {"ok": "not complete" if gaps else "complete", "partial": "partial"}.get(str(status), "not recorded")
        lines.append(f"Coverage: {coverage}{gap_text}")
        contract = manifest.get("contract_status")
        issues = manifest.get("contract_issue_count")
        contract_text = {"valid": "valid", "invalid": "invalid"}.get(str(contract), "not recorded")
        if contract == "invalid" and isinstance(issues, int):
            contract_text += f" ({issues} issue{'' if issues == 1 else 's'}; see validation.json)"
        lines.append(f"Contract: {contract_text}")
        blockers = manifest.get("blocker_count")
        if blockers is None and no_blockers_recorded(manifest):
            blockers = 0
        lines.append(f"Blockers: {blockers if isinstance(blockers, int) else 'not recorded'}")
        lines.append(f"Run ID: {_one_line(manifest.get('run_id') or 'not recorded')}")
        evidence = manifest.get("as_of") or manifest.get("created_utc")
        if evidence:
            lines.append(f"Evidence date: {_one_line(evidence)}")
    if renderer is not None:
        parts = []
        if renderer.retries:
            parts.append(f"{renderer.retries} retried request{'' if renderer.retries == 1 else 's'}")
        if renderer.skipped:
            parts.append(f"{len(renderer.skipped)} skipped ({', '.join(renderer.skipped)})")
        if renderer.resumed:
            parts.append(f"{len(renderer.resumed)} resumed from an earlier session ({', '.join(renderer.resumed)})")
        if renderer.failed:
            parts.append(f"{len(renderer.failed)} failed ({', '.join(renderer.failed)})")
        if parts:
            lines.append("Work: " + "; ".join(parts))
    if folder:
        lines.append(f"Run folder: {folder}")
    if report_path:
        lines.append(f"Report: {report_path}")
    elif report_format:
        lines.append("Report: none written" + (f" ({report_error})" if report_error else ""))
    lines.extend(_next_action(word, folder, out_dir, report_format, ambiguous, report_path))
    lines.append(f"Elapsed: {duration}s (time taken says nothing about the outcome)")
    return lines


def _one_line(value: Any) -> str:
    from .reporting import display_text

    return " ".join(display_text(value).split())


def _next_action(word: str, folder: Path | None, out_dir: Path, report_format: str | None, ambiguous: bool,
                 report_path: str | None) -> list[str]:
    fmt = report_format or "html"
    if word == "ABORTED":
        return [
            "Next: fix the cause above and run guided-run again; this run did not finish, "
            f"so nothing it wrote under {out_dir} is a finished audit.",
        ]
    if ambiguous:
        return [
            f"Could not tell which run folder in {out_dir} this run wrote.",
            f"Next: pick the newest folder there, then run: auditex report render <run folder> --format {fmt}",
        ]
    if folder is None:
        return ["Next: no run folder was written; check the messages above, then run guided-run again."]
    if word == "INVALID":
        return [f"Next: read {folder / 'validation.json'}; do not rely on this bundle."]
    if word == "FAILED":
        return [f"Next: read the messages above and {folder / 'run-manifest.json'}; fix the cause and run again."]
    if word == "PARTIAL":
        action = "review the coverage gaps in summary.md, fix access and run again"
    elif word == "STATUS NOT RECORDED":
        action = "check run-manifest.json before using this bundle"
    else:
        action = "review the findings"
    if report_path:
        return [f"Next: {action}."]
    return [f"Next: {action}; render a report with: {_report_command(str(folder), fmt)}"]


def _saved_value(*keys: str) -> str | None:
    for key in keys:
        value = os.environ.get(key)
        if value:
            return value
    return None


def _default_tenant_name(tenant_id: str | None) -> str:
    if not tenant_id or tenant_id == "organizations":
        return "TENANT"
    token = tenant_id.split(".")[0].strip()
    return token.upper() if token else "TENANT"


def _certificate_argv(args: argparse.Namespace) -> list[str]:
    """Pass the certificate options through to the engine unchanged; it loads and checks the key."""
    argv: list[str] = []
    for flag in ("--certificate-path", "--certificate-thumbprint", "--certificate-password-env", "--certificate-password-file"):
        value = getattr(args, flag[2:].replace("-", "_"), None)
        if value:
            argv.extend([flag, str(value)])
    return argv


def _selected_collectors(args: argparse.Namespace) -> set[str]:
    # The same order the engine uses: --collectors, else the preset, else AUDIT_COLLECTORS, else the profile's defaults.
    chosen = args.collectors or ("" if args.collector_preset else os.environ.get("AUDIT_COLLECTORS"))
    names = {name.strip() for name in str(chosen or "").split(",") if name.strip()}
    if names:
        return names
    if args.collector_preset:
        return set(preset_collectors(args.collector_preset))
    return set(get_profile(args.auditor_profile).default_collectors)


def _missing_tools(readiness: dict[str, Any], *, needs_exchange: bool) -> list[str]:
    missing = [*(readiness.get("core_missing") or ([] if readiness.get("core_ready") else ["core"]))]
    if needs_exchange and not readiness.get("exchange_ready"):
        missing.extend(name for name in (readiness.get("exchange_missing") or ["exchange_online_module"])
                       if name not in missing)
    return missing


def _ensure_local_tools(args: argparse.Namespace, readiness: dict[str, Any]) -> int:
    """Check the local tools this run needs; install them only on an explicit request (prompt or --install-tools)."""
    needs_exchange = bool(_selected_collectors(args) & POWERSHELL_COLLECTORS)
    missing = _missing_tools(readiness, needs_exchange=needs_exchange)
    if not missing:
        return 0
    print(f"Local tools missing: {', '.join(missing)}")
    if not is_source_checkout():
        return _continue_without_setup(args, core_missing=bool(_missing_tools(readiness, needs_exchange=False)))
    if args.install_tools:
        install = True
    elif args.non_interactive:
        print("Not installing in a non-interactive run. Run auditex setup, pass --install-tools to install them, "
              "or --skip-tool-check to run without them.")
        return 2
    else:
        install = _confirm("Run setup now?", default=True)
    if not install:
        return 2
    setup_kwargs: dict[str, bool] = {"with_mcp": args.with_mcp}
    if needs_exchange and not readiness.get("exchange_ready"):
        setup_kwargs["with_exchange"] = True
        setup_kwargs["with_pwsh"] = True
    rc = run_setup(**setup_kwargs)
    if rc != 0:
        return rc
    # Setup can end well and still leave a tool missing, so check again and never start the engine without the tools
    # this run needs.
    still_missing = _missing_tools(build_doctor_report().get("readiness") or {}, needs_exchange=needs_exchange)
    if still_missing:
        print(f"Local tools still missing after setup: {', '.join(still_missing)}. Install them and run auditex doctor, "
              "or pass --skip-tool-check to run without them.")
        return 2
    return 0


def _continue_without_setup(args: argparse.Namespace, *, core_missing: bool) -> int:
    """An installed package cannot install tools: print the manual steps and ask whether to run without them."""
    run_setup(with_mcp=args.with_mcp)
    if core_missing or args.non_interactive:
        print("Nothing was installed. Install the missing tools and run auditex doctor, or pass --skip-tool-check to "
              "run without them.")
        return 2
    if _confirm("Run without the Exchange checks? They are then recorded as coverage gaps", default=True):
        return 0
    return 2


def _run_folder_marks(base: Path) -> dict[str, tuple[Path, tuple[int, ...]]]:
    """Run folders under ``base`` keyed by real path, with the identity of their ``run-manifest.json``."""
    marks: dict[str, tuple[Path, tuple[int, ...]]] = {}
    try:
        children = sorted(entry for entry in base.iterdir() if entry.is_dir() and not entry.is_symlink())
    except OSError:
        return marks
    for folder in children:
        try:
            info = (folder / "run-manifest.json").lstat()
        except OSError:
            continue
        if stat.S_ISREG(info.st_mode):
            marks[os.path.realpath(folder)] = (folder, (info.st_dev, info.st_ino, info.st_size,
                                                        info.st_mtime_ns, info.st_ctime_ns))
    return marks


def build_guided_parser() -> argparse.ArgumentParser:
    parser = build_argument_parser(allow_abbrev=False, prog="auditex guided-run", description="Interactive guided tenant audit.")
    parser.add_argument("--flow", choices=flow_choices(), default="auto")
    parser.add_argument("--tenant-id", default=None)
    parser.add_argument("--tenant-name", default=None)
    parser.add_argument("--client-id", default=None, help="The reader app's application (client) ID (else AZURE_CLIENT_ID).")
    parser.add_argument("--certificate-path", default=None, metavar="FILE",
                        help="The reader app's certificate private key file (PEM or PFX, owner-only).")
    parser.add_argument("--certificate-thumbprint", default=None, metavar="SHA1",
                        help="SHA-1 thumbprint of the certificate on the app registration.")
    certificate_password = parser.add_mutually_exclusive_group()
    certificate_password.add_argument("--certificate-password-env", default=None, metavar="NAME",
                                      help="Name of the environment variable holding the key password.")
    certificate_password.add_argument("--certificate-password-file", default=None, metavar="FILE",
                                      help="Owner-only file holding the key password.")
    parser.add_argument("--auditor-profile", default="global-reader", choices=profile_choices())
    parser.add_argument("--out", default="outputs/guided")
    parser.add_argument("--run-name", default=None)
    parser.add_argument("--sensitive-users", metavar="FILE", help="Local sensitive-user list (else AUDITEX_SENSITIVE_USERS_FILE).")
    parser.add_argument("--partner-domains", metavar="FILE", help="Local partner-domain list (else AUDITEX_PARTNER_DOMAINS_FILE).")
    parser.add_argument("--top", type=int, default=None, help=(
        "Explicit per-list row limit; without it lists are paged to the last row, except identity.users, "
        "which stops at 250,000 users with a pagination_not_followed gap if more remain (also with --top 0 "
        "or a larger --top)."
    ))
    parser.add_argument("--page-size", type=int, default=None)
    parser.add_argument("--collectors", default=None,
                        help="Comma-separated collectors to run (else --collector-preset, else AUDIT_COLLECTORS, else the profile).")
    parser.add_argument("--collector-preset", default=None, choices=sorted(load_collector_presets()),
                        help="Named collector preset, such as full, whose permissions auditex setup-guide lists.")
    parser.add_argument("--doh-endpoint", default=None, metavar="URL",
                        help="DNS-over-HTTPS resolver for dns_posture (else AUDITEX_DOH_ENDPOINT, else Cloudflare).")
    parser.add_argument("--throttle-mode", choices=("fast", "safe", "ultra-safe"), default="safe")
    parser.add_argument("--include-blocked", action="store_true")
    parser.add_argument("--with-mcp", action="store_true")
    parser.add_argument("--non-interactive", action="store_true",
                        help="Never prompt; missing local tools stop the run unless --install-tools is given.")
    parser.add_argument("--skip-tool-check", action="store_true")
    parser.add_argument("--install-tools", action="store_true", help=(
        "Install missing local tools without the setup prompt, in a source checkout only "
        "(scripts/bootstrap-local-tools.sh: may use sudo with the system package manager; PowerShell itself "
        "still asks before it installs ExchangeOnlineManagement from PSGallery, so that install needs a terminal)."
    ))
    parser.add_argument("--report-format", choices=REPORT_FORMAT_CHOICES, default=None)
    parser.add_argument("--probe-first", dest="probe_first", action="store_true", default=True)
    parser.add_argument("--no-probe-first", dest="probe_first", action="store_false")
    return parser


def run_guided(args: argparse.Namespace) -> int:
    from azure_tenant_audit.partner_domains import (
        PartnerDomainsError,
        load_partner_domains,
    )
    from azure_tenant_audit.sensitive_users import (
        SensitiveUsersError,
        load_sensitive_users,
    )

    try:
        sensitive_users = load_sensitive_users(getattr(args, "sensitive_users", None))
        partner_domains = load_partner_domains(getattr(args, "partner_domains", None))
    except (SensitiveUsersError, PartnerDomainsError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    plan = flow_plan(args.flow)
    print("Auditex guided run: reader app with a certificate")

    tenant_id = args.tenant_id or _saved_value("AZURE_TENANT_ID")
    tenant_name = args.tenant_name
    client_id = args.client_id or _saved_value("AZURE_CLIENT_ID")
    certificate_path = args.certificate_path
    certificate_thumbprint = args.certificate_thumbprint

    # The tools come before the prompts, so that a missing one never costs the operator the answers they typed.
    doctor = None if args.skip_tool_check else build_doctor_report()
    system = doctor["system"] if doctor is not None else {"os": platform.system(), "machine": platform.machine()}
    print(f"Machine: {system['os']} {system['machine']}")
    if doctor is not None:
        tool_rc = _ensure_local_tools(args, doctor.get("readiness") or {})
        if tool_rc != 0:
            return tool_rc

    if not args.non_interactive:
        tenant_id = tenant_id or _prompt("Tenant id or domain")
        tenant_name = tenant_name or _prompt("Tenant label", default=_default_tenant_name(tenant_id))
        client_id = client_id or _prompt("Reader app client id")
        certificate_path = certificate_path or _prompt("Certificate private key file")
        certificate_thumbprint = certificate_thumbprint or _prompt("Certificate thumbprint")
    else:
        tenant_name = tenant_name or _default_tenant_name(tenant_id)
    if plan.requires_real_tenant and (not tenant_id or tenant_id == "organizations"):
        print("Real tenant id or domain needed")
        return 2
    if not client_id or not certificate_path or not certificate_thumbprint:
        print(
            "The reader app's client id, certificate key file and thumbprint are needed "
            f"(--client-id, --certificate-path, --certificate-thumbprint); see {READER_APP_GUIDE}"
        )
        return 2
    args.certificate_path = certificate_path
    args.certificate_thumbprint = certificate_thumbprint

    argv = [
        "--tenant-name",
        tenant_name,
        "--tenant-id",
        tenant_id,
        "--auditor-profile",
        args.auditor_profile,
        "--out",
        args.out,
        "--throttle-mode",
        args.throttle_mode,
    ]
    if args.top:
        argv.extend(["--top", str(args.top)])
    if args.page_size:
        argv.extend(["--page-size", str(args.page_size)])
    argv.extend(["--client-id", client_id, *_certificate_argv(args)])
    if args.run_name:
        argv.extend(["--run-name", args.run_name])
    # The engine records the preset it is given, so it gets only the one that decides the selection.
    named = any(name.strip() for name in (args.collectors or "").split(","))
    if args.collectors:
        argv.extend(["--collectors", args.collectors])
    if args.collector_preset and not named:
        argv.extend(["--collector-preset", args.collector_preset])
    if args.doh_endpoint:
        argv.extend(["--doh-endpoint", args.doh_endpoint])
    argv.append("--probe-first" if args.probe_first else "--no-probe-first")
    if args.include_blocked:
        argv.append("--include-blocked")

    renderer = ProgressRenderer()
    started = time.time()
    input_kwargs = {"sensitive_users": sensitive_users} if sensitive_users.addresses else {}
    if partner_domains.domains:
        input_kwargs["partner_domains"] = partner_domains
    out_dir = Path(args.out).expanduser()
    before = _run_folder_marks(out_dir)
    try:
        rc = tenant_cli.main(argv, event_listener=renderer, **input_kwargs)
    except KeyboardInterrupt:
        interrupted = _closing_block(
            rc=130, duration=round(time.time() - started, 2), renderer=_interrupted(renderer), folder=None,
            out_dir=out_dir, report_format=args.report_format, report_path=None, report_error=None, ambiguous=True,
        )
        print("\n".join(interrupted))
        raise
    duration = round(time.time() - started, 2)
    after = _run_folder_marks(out_dir)
    written = [folder for key, (folder, mark) in sorted(after.items()) if before.get(key, (None, None))[1] != mark]
    folder = written[0] if len(written) == 1 else None
    report_path: str | None = None
    report_error: str | None = None
    report_failed = False
    if args.report_format and rc in (0, 1):  # 1 is a partial run: it still wrote a bundle
        from .reporting import render_report

        if folder is not None:
            try:
                result = render_report(run_dir=str(folder), format_name=args.report_format, profile=PROFILE_LOCAL)
            except Exception as exc:  # noqa: BLE001 - the audit is saved; its outcome is shown whatever the report does
                report_failed = True
                report_error = f"{_report_failure(exc)}; guided-run exits with status 2"
            else:
                written_to = result.get("output_path") if isinstance(result, dict) else None
                if written_to:
                    report_path = str(written_to)
                else:
                    report_error = "the renderer returned no file name"
    print("\n".join(_closing_block(
        rc=rc, duration=duration, renderer=renderer, folder=folder, out_dir=out_dir,
        report_format=args.report_format, report_path=report_path, report_error=report_error,
        ambiguous=len(written) > 1 or (len(written) == 0 and rc in (0, 1)),
    )))
    return 2 if report_failed else rc


def _report_failure(exc: Exception) -> str:
    """Why the report could not be written, in one masked line; an unexpected error is named by its type only."""
    text = ""
    if isinstance(exc, (OSError, ValueError)):
        text = getattr(exc, "strerror", None) or str(exc)
    return redact_output(_one_line(text)) or type(exc).__name__


def _interrupted(renderer: ProgressRenderer) -> ProgressRenderer:
    renderer.aborted = renderer.aborted or "interrupted before the run finished"
    return renderer
