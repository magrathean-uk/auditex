"""Guided demo of Auditex against a fictional, fully synthetic tenant.

`auditex demo` walks an operator (or a screen recording) through the audit
flow without contacting any tenant: plan read-only access, run the offline
collectors, read the risk summary, open one finding's evidence, follow the
attack path, then build and checksum-verify a customer handoff pack.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import textwrap
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TextIO

from azure_tenant_audit.cli import run_offline
from azure_tenant_audit.resources import resolve_resource_path
from azure_tenant_audit.secret_hygiene import build_argument_parser

from .setup_guide import build_setup_guide

DEMO_SAMPLE = Path("examples/demo_tenant/demo_tenant.json")
FALLBACK_SAMPLE = Path("examples/sample_audit_bundle/known_bad_result.json")
REMEDIATED_SAMPLE = Path("examples/demo_tenant/demo_tenant_remediated.json")
DEMO_TENANT_NAME = "halcyon"
DEMO_RUN_NAME = "demo"
# The demo tenant is a fixed snapshot taken in early October 2026. Judging its devices as of that day (stale sync,
# operating-system end of life) keeps the story, and its score, the same on every run instead of drifting with the clock.
DEMO_AS_OF = datetime(2026, 10, 3, 12, 0, tzinfo=UTC)
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")
_SEVERITY_COLOURS = {"critical": "1;31", "high": "31", "medium": "33", "low": "36", "info": "37"}


@dataclass
class DemoOptions:
    out_dir: Path = Path("outputs/demo")
    sample: Path | None = None
    pause: bool = True
    html: bool = True
    stream: TextIO = field(default_factory=lambda: sys.stdout)
    input_fn: Callable[[str], str] = input
    # The instant date-dependent device evidence is judged at. ``None`` pins the bundled demo tenant to ``DEMO_AS_OF``
    # and judges any other sample as of now.
    as_of: datetime | None = None
    # Columns to fit the transcript to. ``None`` reads the terminal (or COLUMNS) and falls back to 80.
    width: int | None = None


def _terminal_width(options: DemoOptions) -> int:
    if options.width:
        return max(40, int(options.width))
    try:
        columns = int(os.environ.get("COLUMNS", ""))
    except ValueError:
        columns = 0
    return max(40, columns or shutil.get_terminal_size(fallback=(80, 24)).columns)


class _Console:
    def __init__(self, options: DemoOptions) -> None:
        self.width = _terminal_width(options)
        self.stream = options.stream
        self.pause_enabled = options.pause and _is_tty(options.stream)
        self.colour = _is_tty(options.stream) and not os.environ.get("NO_COLOR")
        self.input_fn = options.input_fn
        self.step = 0

    def style(self, text: str, code: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.colour else text

    def line(self, text: str = "") -> None:
        print(text, file=self.stream)

    def heading(self, title: str) -> None:
        self.step += 1
        self.line()
        prefix = f"── Step {self.step}: {title} "
        if len(prefix) + 4 > min(self.width, 64):
            # A narrow terminal or a long title: wrap the title, and draw no rule that would run past the edge.
            lines = textwrap.wrap(f"Step {self.step}: {title}", width=self.width - 3, break_long_words=False) or [""]
            self.line(self.style("── " + lines[0], "1;36"))
            for extra in lines[1:]:
                self.line(self.style("   " + extra, "1;36"))
            return
        self.line(self.style(prefix, "1;36") + self.style("─" * max(4, min(self.width, 64) - len(prefix)), "36"))

    def wrapped(self, text: str, *, indent: int = 2, hang: int | None = None, code: str | None = None) -> None:
        """Print ``text`` wrapped to the terminal. A word longer than the line (an identifier, a path) stays whole."""
        hang = indent + 2 if hang is None else hang
        lines = textwrap.wrap(
            text, width=self.width, initial_indent=" " * indent, subsequent_indent=" " * hang,
            break_long_words=False, break_on_hyphens=False,
        ) or [" " * indent]
        for line in lines:
            self.line(self.style(line, code) if code else line)

    def field(self, label: str, value: str, *, indent: int = 2, code: str | None = None) -> None:
        """``label  value`` on one line when it fits, else the value whole on the next line."""
        head = " " * indent + label
        one = f"{head} {value}"
        if len(one) <= self.width:
            self.line(self.style(one, code) if code else one)
            return
        self.line(self.style(head, code) if code else head)
        self.line(self.style(" " * (indent + 4) + value, code) if code else " " * (indent + 4) + value)

    def flow(self, items: list[tuple[str, str]], *, indent: int = 2, sep: str = "   ") -> None:
        """Items as (plain, styled) pairs packed onto lines that fit the terminal."""
        row: list[str] = []
        used = indent
        for plain, styled in items:
            if row and used + len(sep) + len(plain) > self.width:
                self.line(" " * indent + sep.join(row))
                row, used = [], indent
            used += (len(sep) if row else 0) + len(plain)
            row.append(styled)
        if row:
            self.line(" " * indent + sep.join(row))

    def severity(self, severity: str) -> str:
        label = f"{severity.upper():<8}"
        return self.style(label, _SEVERITY_COLOURS.get(severity, "0"))

    def pause(self) -> None:
        if self.pause_enabled:
            try:
                prompt = self.style("\n  Press Enter to continue… ", "2")
                if self.input_fn is input:
                    from azure_tenant_audit.guarded_io import read_guarded_stdin
                    print(prompt, end="", file=self.stream, flush=True)
                    read_guarded_stdin(line=True)
                else:
                    self.input_fn(prompt)
            except EOFError:
                self.pause_enabled = False


def _is_tty(stream: TextIO) -> bool:
    try:
        return bool(stream.isatty())
    except (AttributeError, ValueError):
        return False


def build_demo_parser() -> argparse.ArgumentParser:
    parser = build_argument_parser(
        allow_abbrev=False,
        prog="auditex demo",
        description="Walk through Auditex on a fictional, synthetic tenant. No tenant is contacted.",
    )
    parser.add_argument("--out", default="outputs/demo", help="Empty folder for the demo run, pack and explorer.")
    parser.add_argument("--sample", default=None, help="Use another offline sample instead of the demo tenant.")
    parser.add_argument("--no-pause", action="store_true", help="Run every step without waiting for Enter.")
    parser.add_argument("--no-html", action="store_true", help="Skip writing the HTML explorer.")
    return parser


def _load_json(path: Path) -> Any:
    from azure_tenant_audit.resources import read_selected_resource
    return json.loads(read_selected_resource(path, default=str(DEMO_SAMPLE), field="input").decode("utf-8"))


def _demo_sample(options: DemoOptions) -> Path:
    if options.sample is not None:
        own = options.sample.expanduser()
        if not own.is_absolute() and own.exists():
            return Path(os.path.abspath(own))
        return resolve_resource_path(own)
    for candidate in (DEMO_SAMPLE, FALLBACK_SAMPLE):
        resolved = resolve_resource_path(candidate)
        if resolved.exists():
            return resolved
    return resolve_resource_path(DEMO_SAMPLE)


def _demo_report(console: _Console, run_dir: Path) -> tuple[dict[str, Any], list[dict[str, Any]]] | None:
    from .run_bundle import RunBundle

    _, pack = RunBundle(run_dir).report_pack()
    findings = pack.get("findings") if isinstance(pack, dict) else None
    if not isinstance(findings, list) or not all(isinstance(row, dict) for row in findings):
        console.wrapped("The report pack has no readable findings register.", code="31")
        return None
    return pack, findings


def _company_name(sample: dict[str, Any]) -> str:
    organizations = ((sample.get("identity") or {}).get("organization") or {}).get("value") or []
    for organization in organizations:
        if isinstance(organization, dict) and organization.get("displayName"):
            return str(organization["displayName"])
    return "a fictional demo tenant"


def _sorted_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    def rank(item: dict[str, Any]) -> tuple[int, str]:
        severity = str(item.get("severity") or "info")
        return (SEVERITY_ORDER.index(severity) if severity in SEVERITY_ORDER else len(SEVERITY_ORDER), str(item.get("id")))

    return sorted(findings, key=rank)


def _evidence_record(run_dir: Path, ref: dict[str, Any]) -> dict[str, Any] | None:
    artifact = run_dir / str(ref.get("artifact_path") or "")
    if not artifact.is_file():
        return None
    try:
        payload = _load_json(artifact)
    except (OSError, json.JSONDecodeError):
        return None
    records = payload.get("records") if isinstance(payload, dict) else payload
    if not isinstance(records, list):
        return None
    for record in records:
        if isinstance(record, dict) and record.get("key") == ref.get("record_key"):
            return record
    return None


def _verdict(console: _Console, result: Any) -> str:
    """The verification verdict a check returned, in words: valid, INVALID, or not recorded when it gave none."""
    valid = result.get("valid") if isinstance(result, dict) else None
    if valid is True:
        return console.style("valid", "32")
    if valid is False:
        return console.style("INVALID", "31")
    return console.style("not recorded", "2")


def _compact(value: Any, limit: int = 96) -> str:
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, default=str)
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _step_plan(console: _Console) -> None:
    console.heading("Plan read-only access before asking an admin for anything")
    guide = build_setup_guide(provider="m365", collector_preset="full")
    permissions = guide.get("graph_permissions") or []
    write_capable = {row.get("permission"): row for row in guide.get("scope_warnings") or [] if row.get("risk") == "write_capable"}
    writable = [name for name in permissions if name in write_capable]
    others = [(str(row.get("permission")), str(row.get("api"))) for row in guide.get("exchange_permission_grants") or []]
    others += [(name, "Office 365 SharePoint Online") for name in guide.get("sharepoint_application_permissions") or []]
    assertions = guide.get("provider_assertions") or {}
    console.line(f"  Collectors planned:      {len(guide.get('selected_collectors') or [])}")
    console.wrapped(f"Graph permissions:       {len(permissions)} ({len(writable)} with write access)")
    for name, api in others:
        capable = " (write-capable, used only for reading)" if name in write_capable else ""
        console.wrapped(f"Other API permission: {name} on {api}{capable}", hang=4)
    console.line(f"  Writes to the tenant:    {'no' if not assertions.get('production_writes') else 'YES'}")
    console.line(f"  Reads mail bodies:       {'no' if not assertions.get('mailbox_body_reads') else 'YES'}")
    console.line(f"  Reads file contents:     {'no' if not assertions.get('sharepoint_file_content_reads') else 'YES'}")
    console.wrapped("Full plan: auditex setup-guide m365 --collector-preset full --format md", code="2", hang=4)
    console.pause()


def _step_run(console: _Console, sample_path: Path, sample: dict[str, Any], out_dir: Path, as_of: datetime | None) -> Path | None:
    console.heading("Collect evidence (offline replay, nothing leaves this machine)")
    collectors = [key for key in sample if not key.startswith("_")]
    rc = run_offline(sample_path, out_dir / "runs", DEMO_TENANT_NAME, DEMO_RUN_NAME, plane="full", as_of=as_of)
    run_dir = out_dir / "runs" / f"{DEMO_TENANT_NAME}-{DEMO_RUN_NAME}"
    if rc != 0 or not run_dir.is_dir():
        console.line(console.style(f"  Offline run failed (exit {rc}).", "31"))
        return None
    state = _load_json(run_dir / "checkpoints" / "checkpoint-state.json").get("collectors", {})
    for name in collectors:
        row = state.get(name) if isinstance(state.get(name), dict) else {}
        recorded = row.get("status")
        count = row.get("item_count")
        word = str(recorded) if recorded else "status not recorded"
        mark = console.style("✔", "32") if recorded == "ok" else console.style("!", "33" if recorded else "2")
        records = "records not recorded" if count is None else f"{count} records"
        # The word stays in the transcript when colour and glyphs are lost (redirected output).
        plain = f"  ! {name}: {records}, {word}"
        if len(plain) <= console.width:
            console.line(f"  {mark} {name}: {records}, {word}")
        else:
            console.line(f"  {mark} {name}")
            console.wrapped(f"{records}, {word}", indent=4)
    validation = _load_json(run_dir / "validation.json")
    console.line()
    console.line(f"  Bundle contract: {_verdict(console, validation)}")
    console.field("Run folder:", str(run_dir))
    console.pause()
    return run_dir


def _step_summary(console: _Console, report_pack: dict[str, Any], findings: list[dict[str, Any]]) -> None:
    console.heading("Read the risk summary")
    summary = report_pack.get("summary") or {}
    risk = summary.get("risk") or {}
    grade = risk.get("grade")
    score = risk.get("score")
    console.line(
        f"  Risk grade: {console.severity(str(grade or 'info')).strip() if grade else console.style('not recorded', '2')}"
        f"   score {f'{score}/100' if score is not None else 'not recorded'}"
    )
    counts = summary.get("severity_counts") or {}
    console.flow([
        (f"{level.upper()} {counts[level]}", f"{console.severity(level).strip()} {counts[level]}")
        for level in SEVERITY_ORDER if counts.get(level)
    ])
    categories: dict[str, int] = {}
    for finding in findings:
        category = str(finding.get("category") or "other")
        categories[category] = categories.get(category, 0) + 1
    console.line()
    label_width = min(24, max(10, console.width // 3))
    peak = max(categories.values(), default=0)
    bar_room = max(4, console.width - 2 - label_width - 1 - len(str(peak)) - 2)
    for category, count in sorted(categories.items(), key=lambda item: (-item[1], item[0])):
        # The bar is capped to the terminal; the number beside it is always the exact count.
        bar = "█" * (count if peak <= bar_room else max(1, round(count * bar_room / peak)))
        if len(category) > label_width:
            console.line(f"  {category}")
            console.line(f"  {'':<{label_width}} {bar} {count}")
        else:
            console.line(f"  {category:<{label_width}} {bar} {count}")
    if peak > bar_room:
        console.wrapped("Bars are scaled to fit; the numbers are exact counts.", code="2")
    console.line()
    for finding in _sorted_findings(findings)[:6]:
        mappings = finding.get("framework_mappings") or {}
        tags = ", ".join(
            f"{label} {mappings[key][0]}"
            for key, label in (("cis_m365_v8", "CIS v8"), ("cis_m365_v7", "CIS v7"), ("cis_m365_v3", "CIS v3"),
                               ("mitre_attack", "ATT&CK"))
            if mappings.get(key)
        )
        title_lines = textwrap.wrap(
            str(finding.get("title") or ""), width=console.width, initial_indent=" " * 11, subsequent_indent=" " * 11,
            break_long_words=False, break_on_hyphens=False,
        ) or [" " * 11]
        console.line(f"  {console.severity(str(finding.get('severity')))} {title_lines[0][11:]}")
        for extra in title_lines[1:]:
            console.line(extra)
        if tags:
            console.wrapped(tags, indent=11, hang=11, code="2")
    if findings:
        console.wrapped(
            f"{len(findings)} findings in total; the six most severe are shown. The CIS and ATT&CK references are "
            "each finding's first mapping, examples of where it lands, not a compliance result.", code="2")
    console.pause()


def _step_evidence(console: _Console, run_dir: Path, report_pack: dict[str, Any], findings: list[dict[str, Any]]) -> None:
    console.heading("Open one finding and its evidence")
    if not findings:
        console.line("  No findings in this run.")
        return
    finding = _sorted_findings(findings)[0]
    console.line(f"  {console.severity(str(finding.get('severity')))}")
    console.wrapped(str(finding.get("title")), indent=4, hang=4)
    console.field("Rule:", str(finding.get("rule_id")))
    console.wrapped(f"Affected: {_compact(finding.get('affected_objects'), 300)}", hang=4)
    if finding.get("impact"):
        console.wrapped(f"Impact: {_compact(finding.get('impact'), 300)}", hang=4)
    for ref in (finding.get("evidence_refs") or [])[:1]:
        console.field("Evidence:", str(ref.get("artifact_path")))
        console.wrapped(f"→ record {ref.get('record_key')}", indent=4, hang=6)
        record = _evidence_record(run_dir, ref)
        if record:
            shown = [(key, value) for key, value in record.items() if key not in {"id", "key", "kind", "source"}]
            for key, value in shown[:7]:
                console.wrapped(f"{key}: {_compact(value, 200)}", indent=13, hang=15, code="2")
    proof = next((row for row in report_pack.get("proof_table") or [] if row.get("finding_id") == finding.get("id")), None)
    if proof:
        status = proof.get("proof_status") or "not recorded"
        console.wrapped(
            f"Proof row: {status} · {proof.get('evidence_count')} evidence ref(s) · confidence {proof.get('confidence')}", hang=4)
    if finding.get("remediation"):
        console.wrapped(f"Fix: {_compact(finding.get('remediation'), 300)}", hang=4)
    # Proof is counted by state, so a partly supported finding is not rolled into "supported" and an accepted risk or
    # an unassessed finding is named as such. A state the run did not record is counted as not recorded.
    finding_ids = {item.get("id") for item in findings}
    states: dict[str, int] = {}
    recorded_ids = set()
    for row in report_pack.get("proof_table") or []:
        if row.get("finding_id") in finding_ids:
            recorded_ids.add(row.get("finding_id"))
            state = str(row.get("proof_status") or "not recorded")
            states[state] = states.get(state, 0) + 1
    unproven = len(finding_ids - recorded_ids)
    # A finding can have several proof rows, so the line names both numbers.
    rows = sum(states.values())
    parts = [f"{count} {state.replace('_', ' ')}" for state, count in sorted(states.items())]
    if unproven:
        parts.append(f"{unproven} with no proof row")
    accepted = sum(1 for item in findings if item.get("status") == "accepted_risk")
    console.line()
    console.wrapped(f"{rows} proof rows for {len(findings)} findings: {', '.join(parts) or 'none recorded'}.", code="1")
    if accepted:
        console.wrapped(f"{accepted} are accepted risk: a decision to live with them, not proof they are safe.", code="2")
    console.pause()


_BREAKPOINT_ACTIONS = {
    "owns": "remove {from_} as owner of {to}",
    "has_app_role": "revoke {to} from {from_}",
    "consented": "revoke the {to} consent granted to {from_}",
    "has_role": "remove {from_} from {to}",
    "member_of": "remove {from_} from group {to}",
    "no_mfa": "require MFA for {from_}",
}


def _breakpoint_action(breakpoints: list[dict[str, Any]]) -> str | None:
    for breakpoint in breakpoints:
        template = _BREAKPOINT_ACTIONS.get(str(breakpoint.get("edge")))
        if template and breakpoint.get("from") != breakpoint.get("to"):
            return template.format(from_=breakpoint.get("from"), to=breakpoint.get("to"))
    return None


def _step_attack_path(console: _Console, report_pack: dict[str, Any]) -> None:
    console.heading("Follow the attack path an intruder would take")
    paths = report_pack.get("attack_paths") or []
    if not paths:
        console.line("  No multi-stage attack path in this run.")
        console.pause()
        return
    for path in paths[:2]:
        hops = path.get("hops") or []
        if not hops:
            console.line(f"  {console.severity(str(path.get('severity')))}")
            console.wrapped(" → ".join(path.get("chain") or []), indent=4, hang=6)
            for stage in path.get("findings") or []:
                console.wrapped(f"{stage.get('stage')}: {_compact(stage.get('title'), 200)}", indent=5, hang=7)
            continue
        console.line(f"  {console.severity(str(path.get('severity')))}")
        console.wrapped(f"{path.get('source')}  ⇒  {path.get('target')}", indent=4, hang=6)
        for hop in hops:
            technique = f"  (ATT&CK {hop.get('technique')})" if hop.get("technique") else ""
            console.wrapped(
                f"{str(hop.get('edge')).replace('_', ' ')}: {_compact(hop.get('from'), 80)} → {_compact(hop.get('to'), 80)}{technique}",
                indent=5, hang=7)
        fix = _breakpoint_action(path.get("breakpoints") or [])
        if fix:
            console.wrapped(f"Break it: {fix}", indent=5, hang=7, code="32")
        console.line()
    console.pause()


_FRAMEWORK_LABELS = {
    "cis_m365_v8": "CIS M365 v8",
    "cis_m365_v7": "CIS M365 v7",
    "cisa_scuba": "CISA SCuBA v1.8",
    "ms_secure_score": "Microsoft Secure Score",
    "ms_zero_trust": "Microsoft Zero Trust",
    "mcsb": "MCSB v2 (preview)",
    "cyber_essentials": "Cyber Essentials v3.3",
}


def _step_detection_and_baselines(console: _Console, report_pack: dict[str, Any]) -> None:
    detection = report_pack.get("detection_coverage") or {}
    alignment = report_pack.get("baseline_alignment") or {}
    if not detection.get("signals") and not alignment.get("frameworks"):
        return
    console.heading("Would anyone notice? Detection coverage and baselines")
    marks = {"on": console.style("on ", "32"), "off": console.style("OFF", "1;31"), "unknown": console.style("?  ", "2")}
    for signal in detection.get("signals") or []:
        title = str(signal.get("title") or signal.get("name") or "")
        first, *rest = textwrap.wrap(title, width=console.width - 6, break_long_words=False) or [""]
        console.line(f"  {marks.get(signal.get('status'), '   ')} {first}")
        for part in rest:
            console.line("      " + part)
    if detection.get("signals"):
        console.wrapped("? = not collected in this run, never counted as off", code="2")
    frameworks = alignment.get("frameworks") if isinstance(alignment.get("frameworks"), dict) else {}
    if frameworks:
        console.line()
        for key, framework in frameworks.items():
            counts = framework.get("status_counts") or {}
            name = _compact(_FRAMEWORK_LABELS.get(key) or f"{framework.get('title') or key} {framework.get('version') or ''}".strip(), 24)
            unassessed = counts.get("not_assessed")
            label = name if console.width < 70 and unassessed else f"{name:<24}"
            states = [(f"{counts.get('fail', 0)} fail", "31"), (f"{counts.get('pass', 0)} pass", "32")]
            if unassessed:
                states.append((f"{unassessed} not assessed", "33"))
            console.flow([(label, label), *((text, console.style(text, colour)) for text, colour in states)], sep="  ")
    overall = (alignment.get("secure_score") or {}).get("overall") or {}
    if overall:
        console.wrapped(f"Microsoft Secure Score: {overall.get('current_score')}/{overall.get('max_score')} ({overall.get('percentage')}%)")
    console.pause()


def summary_gap_count(summary: Any) -> int | None:
    """Coverage gaps a report-pack summary recorded; None when it did not say (never read as zero)."""
    if not isinstance(summary, dict):
        return None
    count = summary.get("coverage_gap_count")
    if isinstance(count, int) and not isinstance(count, bool):
        return count
    gaps = summary.get("coverage_gaps")
    return len(gaps) if isinstance(gaps, list) else None


def _report_gap_count(report_pack: dict[str, Any]) -> int | None:
    """The coverage gaps of a run. The summary holds the count only when there are gaps; the executive summary always does."""
    count = summary_gap_count(report_pack.get("summary"))
    return summary_gap_count(report_pack.get("executive_summary")) if count is None else count


def _step_remediation(
    console: _Console, sample_path: Path, out_dir: Path, findings: list[dict[str, Any]], report_pack: dict[str, Any],
    as_of: datetime | None,
) -> bool:
    """Re-audit the fixed tenant and show the change; False when the re-audit failed."""
    remediated_path = sample_path.with_name(REMEDIATED_SAMPLE.name)
    if not remediated_path.is_file():
        return True
    console.heading("Fix the worst issues, re-audit, and prove the change")
    remediated = _load_json(remediated_path)
    for change in (remediated.get("_fixture_provenance") or {}).get("remediations") or []:
        console.wrapped(f"• {change}", hang=4)
    if run_offline(remediated_path, out_dir / "runs", DEMO_TENANT_NAME, "after-fixes", plane="full", as_of=as_of) != 0:
        console.line(console.style("  Re-audit failed (no before/after comparison was made).", "31"))
        return False
    before_dir = out_dir / "runs" / f"{DEMO_TENANT_NAME}-{DEMO_RUN_NAME}"
    after_dir = out_dir / "runs" / f"{DEMO_TENANT_NAME}-after-fixes"
    report = _demo_report(console, after_dir)
    if report is None:
        return False
    after_pack, after = report
    risk = (report_pack.get("summary") or {}).get("risk") or {}
    after_risk = (after_pack.get("summary") or {}).get("risk") or {}
    # Use the same finding classifications as the Explorer and the comparison command.
    from .compare import build_finding_delta

    delta = build_finding_delta({"path": str(before_dir)}, {"path": str(after_dir)})
    resolved = delta["resolved"]
    by_severity: dict[str, int] = {}
    for item in resolved:
        by_severity[str(item.get("severity"))] = by_severity.get(str(item.get("severity")), 0) + 1
    console.line()
    by_text = ", ".join(
        f"{count} {severity}"
        for severity, count in sorted(by_severity.items(), key=lambda kv: SEVERITY_ORDER.index(kv[0]) if kv[0] in SEVERITY_ORDER else 9)
    )
    newly_assessed = len(delta["newly_assessed"])
    console.wrapped(
        f"Findings: {len(findings)} → {len(after)}   resolved {len(resolved)}{f' ({by_text})' if by_text else ''}"
        f"   not reassessed {len(delta['not_reassessed'])}   new {len(delta['new'])}"
        f"{f'   newly assessed {newly_assessed}' if newly_assessed else ''}", hang=4)
    console.wrapped(f"Risk: {risk.get('grade')} {risk.get('score')}/100  →  {after_risk.get('grade')} {after_risk.get('score')}/100", hang=4)
    # A finding that is gone from the re-audit is only "resolved" when that run assessed the same ground.
    before_gaps = _report_gap_count(report_pack)
    after_gaps = _report_gap_count(after_pack)
    if before_gaps is None or after_gaps is None:
        console.wrapped("Coverage: not recorded for one or both runs, so a finding that disappeared may be unassessed "
                        "rather than fixed.", code="33", hang=4)
    elif before_gaps or after_gaps:
        console.wrapped(
            f"Coverage: {before_gaps} gap(s) before, {after_gaps} after. A finding that disappeared where coverage is "
            "missing may be unassessed rather than fixed.", code="33", hang=4)
    else:
        console.wrapped("Coverage: no gaps recorded in either run.", code="2", hang=4)
    console.wrapped(f"Full diff: auditex compare --format md --run-dir {before_dir} --run-dir {after_dir}", code="2", hang=6)
    console.pause()
    return True


def _step_handoff(console: _Console, run_dir: Path, out_dir: Path) -> bool:
    """Write, verify, edit and restore a customer pack; False when any verification gave an unexpected answer."""
    from .reporting import verify_enterprise_handoff_pack, write_enterprise_handoff_pack

    console.heading("Hand over a checksum-verified customer pack")
    pack_dir = out_dir / "customer-pack"
    write_enterprise_handoff_pack(str(run_dir), str(pack_dir))
    verified = verify_enterprise_handoff_pack(str(pack_dir))
    checked = verified.get("checked_file_count")
    console.field("Pack written:", str(pack_dir))
    console.line(f"  Files checked: {checked if checked is not None else 'count not recorded'}")
    console.line(f"  verify-pack:  {_verdict(console, verified)}")
    succeeded = verified.get("valid") is True
    target = pack_dir / "handoff.md"
    if target.is_file():
        from azure_tenant_audit.guarded_io import read_guarded_bytes
        from azure_tenant_audit.private_io import write_private_bytes
        original = read_guarded_bytes(target, field="input")
        write_private_bytes(target, original + b"\nEdited after handover.\n")
        tampered = verify_enterprise_handoff_pack(str(pack_dir))
        codes = sorted({str(issue.get("code")) for issue in tampered.get("issues") or []})
        # The verdict shown is the one the check returned; an edit that is not caught is said to be unexpected.
        expected = tampered.get("valid") is False
        note = f" ({', '.join(codes)})" if codes else ""
        if not expected:
            note += " - unexpected: the edit was not caught"
            succeeded = False
        console.wrapped(f"Edit one line of handoff.md, verify again: {_verdict(console, tampered)}{note}", hang=4)
        write_private_bytes(target, original)
        restored = verify_enterprise_handoff_pack(str(pack_dir))
        succeeded = succeeded and restored.get("valid") is True
        console.wrapped(
            f"Restore the file, verify again: {_verdict(console, restored)}"
            f"{'' if restored.get('valid') is True else ' - unexpected: the restored pack should verify'}", hang=4)
    console.pause()
    return succeeded


def _step_explorer(console: _Console, run_dir: Path, out_dir: Path) -> None:
    from .explorer import write_explorer

    console.heading("Explore the run in a browser")
    after_dir = out_dir / "runs" / f"{DEMO_TENANT_NAME}-after-fixes"
    runs = [run_dir, after_dir] if (after_dir / "run-manifest.json").is_file() else [run_dir]
    path = write_explorer(runs, out_dir / "explorer.html")
    console.field("Open:", path.resolve().as_uri())
    console.wrapped("One self-contained HTML file: findings, evidence, attack paths, permissions. No network calls.", code="2")
    if len(runs) > 1:
        console.wrapped("Both runs are embedded: switch runs in the header, or open Before / after.", code="2")


def run_demo(options: DemoOptions) -> int:
    console = _Console(options)
    sample_path = _demo_sample(options)
    if not sample_path.exists():
        console.line(f"Demo sample not found: {sample_path}")
        return 2
    sample = _load_json(sample_path)
    from azure_tenant_audit.collectors.targeted_users_coverage import sanitise_sample

    # Console labels precede offline replay. Use a minimised copy for every label; run_offline still reads the
    # original file and applies its own fresh binding before writing evidence.
    display_sample = sanitise_sample(sample, None, None)
    provenance = display_sample.get("_fixture_provenance") or {}
    if not isinstance(provenance, dict):
        provenance = {}
    # Anchor the run folder to the cwd now: later reads resolve relative paths against resource roots, not the cwd.
    out_dir = Path(os.path.abspath(options.out_dir.expanduser()))
    from azure_tenant_audit.guarded_io import UnsafeRunFileError
    from azure_tenant_audit.private_io import make_private_dirs
    if out_dir.is_symlink() or (out_dir.exists() and (not out_dir.is_dir() or any(out_dir.iterdir()))):
        if not out_dir.is_symlink() and out_dir.is_dir():
            print("The demo folder (--out) is not empty: remove it, or pass another --out, to run the demo again.",
                  file=sys.stderr)
        raise UnsafeRunFileError("out")
    make_private_dirs(out_dir)

    console.line(console.style("Auditex demo", "1"))
    supplied = options.sample is not None
    bundled_pair = not supplied and sample_path == resolve_resource_path(DEMO_SAMPLE)
    fixture = provenance.get("fixture_id", sample_path.name)
    console.wrapped(f"Tenant: {_company_name(display_sample)}  ·  fixture {fixture}", indent=0, hang=2)
    if not supplied:
        console.wrapped("All data is fictional and replayed offline. No Microsoft 365 tenant is contacted.", indent=0, hang=0, code="33")
    else:
        # A supplied file is the operator's own: its contents are not asserted to be fictional.
        recorded = provenance.get("description") or provenance.get("source") or provenance.get("origin")
        console.wrapped(f"Replaying the supplied sample {sample_path.name} offline.", indent=0, hang=0, code="33")
        console.wrapped("No Microsoft 365 tenant is contacted.", indent=0, hang=0, code="33")
        console.wrapped(
            f"Its provenance is {_compact(recorded, 160) if recorded else 'not recorded in the file'}, so Auditex does "
            "not claim its data is fictional.", indent=0, hang=0, code="33")
    console.pause()

    as_of = options.as_of
    if as_of is None and bundled_pair:
        as_of = DEMO_AS_OF
        console.wrapped(f"Devices are judged as of {as_of:%-d %B %Y}, when the fictional snapshot was taken, "
                        "so the demo reads the same on every run.", indent=0, hang=0)
    _step_plan(console)
    run_dir = _step_run(console, sample_path, display_sample, out_dir, as_of)
    if run_dir is None:
        return 1
    report = _demo_report(console, run_dir)
    if report is None:
        return 1
    report_pack, findings = report
    _step_summary(console, report_pack, findings)
    _step_evidence(console, run_dir, report_pack, findings)
    _step_attack_path(console, report_pack)
    _step_detection_and_baselines(console, report_pack)
    remediated = not bundled_pair or _step_remediation(console, sample_path, out_dir, findings, report_pack, as_of)
    handed_over = _step_handoff(console, run_dir, out_dir)
    if options.html:
        _step_explorer(console, run_dir, out_dir)

    console.line()
    console.line(console.style("Run it on your own tenant:", "1"))
    console.wrapped("Examples only: replace each <placeholder> with your own value.", code="2")
    console.wrapped("auditex setup-guide m365 --collector-preset full --format md", hang=6)
    console.wrapped("auditex probe live --tenant-name CONTOSO --tenant-id <tenant> --collector-preset full --client-id <app-id> "
                    "--certificate-path <private-key-file> --certificate-thumbprint <sha1-thumbprint>", hang=6)
    console.wrapped("(the reader app's grant: docs/guides/reader-app-permissions.md)")
    return 0 if remediated and handed_over else 1


def main(argv: list[str]) -> int:
    from azure_tenant_audit.cli_guard import parse_guarded
    args = parse_guarded(build_demo_parser(), argv)
    return run_demo(
        DemoOptions(
            out_dir=Path(args.out),
            sample=Path(args.sample) if args.sample else None,
            pause=not args.no_pause,
            html=not args.no_html,
        )
    )
