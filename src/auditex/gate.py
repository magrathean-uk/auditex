"""Fail-closed CI gates over finished run bundles.

``auditex gate`` and ``auditex gate-drift`` decide whether a pipeline may
continue, so a missing, empty, unreadable or invalid input must never read as
"nothing found". Each run has to prove four things before its findings count:

* a readable ``run-manifest.json``;
* a contract that is valid as recorded *and* when its structural validation is recomputed
  now;
* a hash manifest (``bundle-hashes.json``) that still matches every artifact, so a bundle edited
  after finalization is blocked. The manifest is unsigned: it stops accidental and naive edits, not
  someone who can rewrite the bundle and re-hash it, and it is not a statement about who wrote the run;
* a readable findings list that agrees with the report pack on every finding's id, status, severity
  and rule;
* collectors that completed (``--allow-partial`` accepts known gaps, but a run
  with no completed collector is never accepted).

A finding counts as accepted (or closed) only when a matching waiver stands behind that status and the
waiver has not expired; the engine never writes a status without one, so a bare ``accepted_risk`` or
``closed`` counts as open, and so does any accepted or closed status whose waiver has expired.

``--expect-manifest-sha256`` (per run) takes the SHA-256 of a run's ``bundle-hashes.json`` received through a
separate channel. The hash manifest is unsigned and the run can be rewritten together with it, so the digest
is the only check that a rewritten run, or one whose manifest was removed and whose contract version was
lowered, cannot pass. A run whose manifest has another digest, or none, is blocked.

Anything else returns ``status: "blocked"`` with a machine-readable ``code``
and a human ``reason``. The CLI turns a blocked or failed result into a
non-zero exit code. Nothing here reads message bodies or file content, and
nothing writes to a run or a tenant.
"""
from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import date
from pathlib import Path
from typing import Any

from azure_tenant_audit.bundle_integrity import (
    integrity_failed,
    manifest_digest_problem,
    normalize_digest,
)
from azure_tenant_audit.conditional_access_plans import (
    Withheld,
    hidden_by_plans,
    severity_rank,
    withheld_rules,
)
from azure_tenant_audit.guarded_io import (
    UnsafeRunFileError,
    current_context,
    guard_session,
    guarded_operation,
    read_guarded_bytes,
)
from azure_tenant_audit.rule_parameters import (
    changed_rule_parameters,
    recorded_rule_parameters,
    rule_only_in,
)
from azure_tenant_audit.run_files import read_run_file
from azure_tenant_audit.waivers import (
    accepted_risk_summary,
    has_expired_waiver,
    has_matching_waiver,
    is_accepted_status,
    waiver_expiry,
)

from .compare import (
    LaterRun,
    NormalizedSections,
    _evaluated_at,
    _parse_utc,
    compare_customer_ids,
    last_session_started,
    match_renamed_findings,
    product_versions,
    require_same_tenant_runs,
)
from .google_workspace.customer_id import CustomerIds
from .run_bundle import RunBundle

SEVERITY_RANKS = {"low": 1, "medium": 2, "high": 3, "critical": 4}
_CLOSED_STATUSES = frozenset({"resolved", "closed"})
# A collector that was skipped as not applicable produced no evidence, but it was never expected to.
_NEUTRAL_COVERAGE = frozenset({"not_applicable"})
_ISSUE_CODE_LIMIT = 10


class GateInputError(Exception):
    """A run input is missing, empty, unreadable or invalid; the gate must fail closed."""

    def __init__(self, code: str, reason: str, **extra: Any) -> None:
        super().__init__(reason)
        self.code = code
        self.reason = reason
        self.extra = extra


def _threshold(fail_on: str) -> tuple[str, int]:
    threshold = fail_on.strip().lower()
    if threshold not in SEVERITY_RANKS:
        raise ValueError(f"unsupported --fail-on severity: {fail_on}")
    return threshold, SEVERITY_RANKS[threshold]


def _blocked(error: GateInputError, **context: Any) -> dict[str, Any]:
    return {
        "pass": False,
        "status": "blocked",
        "code": error.code,
        "reason": error.reason,
        **context,
        **error.extra,
    }


def _finding_text(row: Mapping[str, Any], field: str) -> str:
    return str(row.get(field) or "").strip().lower()


def _severity(row: Mapping[str, Any]) -> str:
    return _finding_text(row, "severity") or "medium"


def _claimed_class(row: Mapping[str, Any]) -> str:
    """The class a finding's status claims: ``accepted``, ``closed`` or ``open`` (anything unrecognised)."""
    status = _finding_text(row, "status")
    if is_accepted_status(status):
        return "accepted"
    if status in _CLOSED_STATUSES:
        return "closed"
    return "open"


def _status_class(row: Mapping[str, Any], *, today: date | None = None) -> str:
    """``accepted``, ``closed`` or ``open``. Anything unrecognised stays open (fail closed).

    An accepted or closed status counts only when a matching waiver stands behind it and that waiver has not
    expired. The engine writes ``accepted_risk`` only together with the waiver it matched (it never matches an
    expired one) and never writes ``closed`` or ``resolved``, so a status without a waiver is an edit, and a
    status on an expired waiver is a finding whose acceptance has lapsed: both stay open, whatever the status
    value says.
    """
    claimed = _claimed_class(row)
    if claimed != "open" and (not has_matching_waiver(row) or has_expired_waiver(row, today=today)):
        return "open"
    return claimed


def _unbacked_status_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Findings that claim an accepted or closed status with no matching waiver (counted as open)."""
    return [row for row in rows if _claimed_class(row) != "open" and not has_matching_waiver(row)]


def _is_expired_claim(row: Mapping[str, Any], *, today: date | None = None) -> bool:
    """Whether a finding claims an accepted or closed status on a matching waiver that has expired."""
    return _claimed_class(row) != "open" and has_matching_waiver(row) and has_expired_waiver(row, today=today)


def _expired_status_rows(rows: list[dict[str, Any]], *, today: date | None = None) -> list[dict[str, Any]]:
    """Findings that claim an accepted or closed status on a waiver that has expired (counted as open)."""
    return [row for row in rows if _is_expired_claim(row, today=today)]


def _expiry_text(row: Mapping[str, Any]) -> str | None:
    expiry = waiver_expiry(row)
    return expiry.isoformat() if expiry is not None else None


def _expired_reason(row: Mapping[str, Any]) -> str:
    """``stale_accepted_risk`` for an accepted status on an expired waiver, ``expired_waiver`` for a closed one."""
    return "stale_accepted_risk" if _claimed_class(row) == "accepted" else "expired_waiver"


def _unbacked_status_warning(label: str, rows: list[dict[str, Any]]) -> str | None:
    unbacked = _unbacked_status_rows(rows)
    if not unbacked:
        return None
    ids = ", ".join(str(row.get("id")) for row in unbacked[:5])
    more = f" and {len(unbacked) - 5} more" if len(unbacked) > 5 else ""
    return (
        f"{label}: {len(unbacked)} finding(s) claim an accepted or closed status without a matching waiver "
        f"and are counted as open ({ids}{more})"
    )


def _expired_status_warning(label: str, rows: list[dict[str, Any]], *, today: date | None = None) -> str | None:
    expired = _expired_status_rows(rows, today=today)
    if not expired:
        return None
    ids = ", ".join(str(row.get("id")) for row in expired[:5])
    more = f" and {len(expired) - 5} more" if len(expired) > 5 else ""
    return (
        f"{label}: {len(expired)} finding(s) claim an accepted or closed status on a waiver that has expired "
        f"and are counted as open ({ids}{more})"
    )


def _brief(row: Mapping[str, Any], **extra: Any) -> dict[str, Any]:
    return {
        "id": row.get("id"),
        "rule_id": row.get("rule_id"),
        "severity": _severity(row),
        "title": row.get("title"),
        "collector": row.get("collector"),
        **extra,
    }


def _summary_fields(row: Mapping[str, Any]) -> dict[str, Any]:
    return {key: _severity(row) if key == "severity" else value for key, value in row.items() if key in {"severity", "title", "rule_id", "collector"}}


def _open_run(run_dir: str | Path, label: str) -> RunBundle:
    """Structure only: the directory and a non-empty, parseable manifest must exist."""
    root = Path(run_dir)
    if not root.is_dir():
        raise GateInputError("run_dir_missing", f"{label} directory not found: {run_dir}")
    try:
        with guard_session() as guard:
            guard.bind_run(root)
            manifest = json.loads(read_run_file(root, "run-manifest.json"))
    except UnsafeRunFileError:
        raise
    except FileNotFoundError:
        raise GateInputError("missing_manifest", f"{label} has no run-manifest.json: {run_dir}") from None
    except (OSError, ValueError, RecursionError) as exc:
        raise GateInputError("unreadable_manifest", f"{label} run-manifest.json is unreadable: {exc}") from exc
    if not isinstance(manifest, dict) or not manifest:
        raise GateInputError("unreadable_manifest", f"{label} run-manifest.json is empty or not a JSON object")
    return RunBundle(root)


def _read_json_file(path: Path) -> Any:
    return json.loads(read_guarded_bytes(path, field="run-file"))


def _unread_evidence(issue: Mapping[str, Any]) -> bool:
    """Whether a contract error only says that an evidence file is missing or is not JSON."""
    path = str(issue.get("path") or "")
    if issue.get("code") == "missing_manifest_artifact":
        return issue.get("details") in ("findings_path", "coverage_path")
    if issue.get("code") == "invalid_finding_row":
        return True
    return issue.get("code") == "invalid_json_artifact" and (
        path == "coverage.json" or path.startswith(("findings/", "normalized/", "ai_safe/")))


def _verify_contract(bundle: RunBundle, label: str) -> dict[str, Any]:
    """Require a valid recorded contract and recompute the structural validation now.

    The recompute catches missing or malformed artifacts, broken evidence references and unknown
    collectors. It is not an integrity check: nothing here proves the bundle is unmodified, because
    a bundle can be edited and stay structurally valid.
    """
    from azure_tenant_audit.contracts import build_validation_report

    root = bundle.run_dir
    manifest = bundle.manifest()
    try:
        recorded = _read_json_file(root / "validation.json")
    except UnsafeRunFileError:
        raise
    except (OSError, ValueError, RecursionError) as exc:
        raise GateInputError("contract_invalid", f"{label} validation.json is missing or unreadable: {exc}") from exc
    recorded_valid = isinstance(recorded, Mapping) and recorded.get("valid") is True
    if manifest.get("contract_status") != "valid" or not recorded_valid:
        raise GateInputError(
            "contract_invalid",
            f"{label} does not record a valid contract; the manifest contract_status is "
            f"{manifest.get('contract_status')!r} and validation.json is "
            f"{'valid' if recorded_valid else 'not valid'}",
        )
    try:
        report = build_validation_report(run_dir=root, read_only=True)
    except UnsafeRunFileError:
        raise
    except Exception as exc:  # noqa: BLE001 - any failure to validate means the evidence cannot be trusted
        raise GateInputError(
            "contract_invalid", f"{label} contract could not be recomputed: {type(exc).__name__}: {exc}"
        ) from exc
    errors = [issue for issue in report.get("issues") or [] if isinstance(issue, Mapping) and issue.get("severity") == "error"]
    legacy_refs = sum(1 for issue in errors if issue.get("code") == "legacy_unresolved_ref")
    summary = {
        "valid": bool(report.get("valid")),
        "contract_version": report.get("contract_version"),
        "error_count": len(errors),
        "warning_count": int(report.get("warning_count") or 0),
    }
    if not summary["valid"]:
        if errors and all(_unread_evidence(issue) for issue in errors):
            # These checks name the same fault more exactly: a file edited since finalization, a lost findings file.
            _verify_integrity(bundle, label)
            _verify_findings(bundle, label)
        codes = sorted({str(issue.get("code")) for issue in errors})[:_ISSUE_CODE_LIMIT]
        # The gate fails closed either way. A legacy citation is named so that it reads as what it is:
        # a bundle written before references had to resolve, not one that was edited.
        legacy_note = (
            f"; {legacy_refs} legacy_unresolved_ref (citations written before references had to resolve, "
            "not evidence of editing)"
            if legacy_refs
            else ""
        )
        raise GateInputError(
            "contract_invalid",
            f"{label} fails contract validation when recomputed "
            f"({summary['error_count']} errors: {', '.join(codes)}{legacy_note})",
            contract={
                **summary,
                "issue_codes": codes,
                "legacy_unresolved_ref_count": legacy_refs,
                "only_legacy_unresolved_refs": legacy_refs == len(errors),
            },
        )
    return summary


def _verify_expected_digest(bundle: RunBundle, label: str, expected: str) -> str:
    """Require ``bundle-hashes.json`` to have the SHA-256 the caller received separately; return it normalised.

    This is checked before anything else is trusted: it is the one test a run that was rewritten together with
    its manifest, or stripped of the manifest and given an older contract version, cannot pass.
    """
    try:
        wanted = normalize_digest(expected)
    except ValueError as exc:
        raise GateInputError("expected_manifest_sha256_invalid", f"{label}: {exc}") from exc
    integrity = bundle.integrity()
    problem = manifest_digest_problem(integrity, wanted)
    if problem:
        raise GateInputError(
            "expected_manifest_sha256_mismatch",
            f"{label} is not the run the expected manifest digest names ({problem})",
            integrity={
                "status": integrity.get("status"),
                "manifest_sha256": integrity.get("manifest_sha256"),
                "expected_manifest_sha256": wanted,
            },
        )
    return wanted


def _verify_integrity(bundle: RunBundle, label: str) -> tuple[dict[str, Any], list[str]]:
    """Require the hash manifest to match every artifact; return its summary and any warnings.

    ``mismatch`` and ``invalid`` block. ``absent`` is a warning only for a bundle that predates the manifest: a
    bundle finalized under the contract that writes it and found without it is ``invalid`` (reported as
    ``bundle_integrity_absent``), because a bundle that lost its manifest is not trustworthy. Files added after
    finalization are listed as a warning. The manifest is unsigned: this stops accidental and naive edits, not a
    deliberate re-hash, and the contract version it reads is in the bundle; ``--expect-manifest-sha256`` closes both.
    """
    integrity = bundle.integrity()
    status = str(integrity.get("status"))
    summary = {
        "status": status,
        "checked_count": integrity.get("checked_count", 0),
        "unlisted_count": integrity.get("unlisted_count", 0),
        "manifest_sha256": integrity.get("manifest_sha256"),
    }
    if integrity_failed(integrity):
        problem = integrity.get("message") or (
            f"{integrity.get('modified_count', 0)} modified and {integrity.get('missing_count', 0)} missing "
            "artifact(s) since finalization"
        )
        required_missing = integrity.get("manifest_missing_reason") == "required_by_contract"
        raise GateInputError(
            "bundle_integrity_absent" if required_missing else f"bundle_integrity_{status}",
            f"{label} does not match its hash manifest ({problem})",
            integrity={
                **summary,
                "modified": [row.get("path") for row in integrity.get("modified") or []][:_ISSUE_CODE_LIMIT],
                "missing": list(integrity.get("missing") or [])[:_ISSUE_CODE_LIMIT],
                "unexpected": list(integrity.get("unexpected") or [])[:_ISSUE_CODE_LIMIT],
            },
        )
    warnings: list[str] = []
    if status == "absent":
        warnings.append(f"{label} predates the hash manifest, so its artifacts could not be checked for edits")
    if summary["unlisted_count"]:
        warnings.append(
            f"{label} holds {summary['unlisted_count']} file(s) added after finalization that the hash manifest does not list"
        )
    return summary, warnings


def _finding_ids(rows: list[dict[str, Any]]) -> set[str]:
    return {str(row.get("id")) for row in rows}


def _comparison_fields(row: Mapping[str, Any]) -> tuple[str, str, str]:
    return _finding_text(row, "status"), _severity(row), _finding_text(row, "rule_id")


def _disagreeing_findings(file_rows: list[dict[str, Any]], pack_rows: list[dict[str, Any]]) -> list[str]:
    by_id = {str(row.get("id")): row for row in pack_rows}
    differing: list[str] = []
    for row in file_rows:
        other = by_id.get(str(row.get("id")))
        if other is None:
            continue
        if _comparison_fields(row) != _comparison_fields(other):
            differing.append(str(row.get("id")))
    return sorted(differing)


def _verify_findings(bundle: RunBundle, label: str) -> list[dict[str, Any]]:
    """Return the run's findings after checking the findings file and report pack agree.

    A run with no findings at all legitimately has no ``findings/findings.json``; any
    other missing, empty, unreadable or disagreeing findings input is an error.
    """
    root = bundle.run_dir
    manifest = bundle.manifest()
    declared = manifest.get("findings_path")
    relative = str(declared or "findings/findings.json")
    path = root / relative
    if not path.is_file() and (root / "findings/findings.json").is_file():
        path = root / "findings/findings.json"
    relative_path = Path(relative)
    if relative_path.is_absolute() or ".." in relative_path.parts or "\\" in relative:
        raise UnsafeRunFileError("findings_path", reason="outside")

    file_rows: list[dict[str, Any]] | None = None
    if path.is_file():
        try:
            payload = _read_json_file(path)
        except UnsafeRunFileError:
            raise
        except (OSError, ValueError, RecursionError) as exc:
            raise GateInputError("unreadable_findings", f"{label} {relative} is empty or unreadable: {exc}") from exc
        if not isinstance(payload, list) or any(not isinstance(item, dict) for item in payload):
            raise GateInputError("unreadable_findings", f"{label} {relative} must be a JSON list of finding objects")
        file_rows = payload
    elif declared:
        raise GateInputError("missing_findings", f"{label} manifest declares {relative} but the file is missing")

    pack_path, pack = bundle.report_pack()
    pack_rows = pack.get("findings") if isinstance(pack, Mapping) else None
    if pack_path is None or not isinstance(pack_rows, list) or any(not isinstance(item, dict) for item in pack_rows):
        raise GateInputError("unreadable_findings", f"{label} reports/report-pack.json has no readable findings list")

    for source, rows in (("report pack", pack_rows), (relative, file_rows or [])):
        if any(not str(row.get("id") or "").strip() for row in rows):
            raise GateInputError("unreadable_findings", f"{label} {source} contains a finding without an id")
        if len(_finding_ids(rows)) != len(rows):
            raise GateInputError("findings_inconsistent", f"{label} {source} must have unique finding IDs")
    if file_rows is None:
        if pack_rows:
            raise GateInputError(
                "missing_findings",
                f"{label} report pack lists {len(pack_rows)} findings but {relative} is missing",
            )
        if manifest.get("findings_count"):
            raise GateInputError(
                "missing_findings",
                f"{label} manifest records {manifest.get('findings_count')} findings but {relative} is missing",
            )
        return []
    count = manifest.get("findings_count")
    if (isinstance(count, int) and count != len(file_rows)) or _finding_ids(file_rows) != _finding_ids(pack_rows):
        raise GateInputError(
            "findings_inconsistent",
            f"{label} {relative} ({len(file_rows)} findings) disagrees with the manifest or the report pack "
            f"({len(pack_rows)} findings)",
        )
    differing = _disagreeing_findings(file_rows, pack_rows)
    if differing:
        raise GateInputError(
            "findings_inconsistent",
            f"{label} {relative} and the report pack disagree on the status, severity or rule of "
            f"{len(differing)} finding(s): {', '.join(differing[:5])}",
            disagreeing_findings=differing[:_ISSUE_CODE_LIMIT],
        )
    return bundle.finding_rows()


def _assess_coverage(bundle: RunBundle) -> dict[str, Any]:
    coverage = bundle.collector_coverage()
    overall = str(bundle.manifest().get("overall_status") or "unknown")
    completed = sorted(name for name, row in coverage.items() if row["complete"])
    incomplete = [
        {"collector": name, "status": row["status"]}
        for name, row in sorted(coverage.items())
        if not row["complete"] and row["status"] not in _NEUTRAL_COVERAGE
    ]
    return {
        "overall_status": overall,
        "complete": overall == "ok" and not incomplete,
        "completed_collectors": completed,
        "incomplete_collectors": incomplete,
        "not_applicable_collectors": sorted(
            name for name, row in coverage.items() if row["status"] in _NEUTRAL_COVERAGE
        ),
        "section_gaps": _manifest_section_gaps(bundle),
    }


def _manifest_section_gaps(bundle: RunBundle) -> list[dict[str, Any]]:
    """The section-scoped gaps the manifest's ``coverage_gaps`` name: reads that were cut or refused while their collector stayed ``ok``."""
    gaps: list[dict[str, Any]] = []
    for gap in bundle.manifest().get("coverage_gaps") or []:
        if not isinstance(gap, Mapping):
            continue
        for item in gap.get("section_gaps") or []:
            if isinstance(item, Mapping) and item.get("collector") and item.get("section"):
                gaps.append({key: item[key] for key in ("collector", "section", "status", "reason", "rows_collected") if key in item})
    return gaps


def _section_gap_warning(label: str, gaps: list[dict[str, Any]]) -> str | None:
    """A warning, never a block: the collectors are complete, so the gate accepts the run, but the rules that read the cut section are not assessed."""
    if not gaps:
        return None
    named = ", ".join(f"{item['collector']}.{item['section']} ({item.get('status')}, {item.get('reason')})" for item in gaps[:5])
    more = f" and {len(gaps) - 5} more" if len(gaps) > 5 else ""
    return (
        f"{label} has {len(gaps)} section-scoped read(s) that were cut or refused while their collector stayed ok "
        f"({named}{more}); the rules that read them are not assessed"
    )


def _outside_declared_warning(bundle: RunBundle, label: str) -> str | None:
    """A warning when the transport log shows calls the run's collectors never declared (a block would be too blunt:
    a collector may legitimately reach an endpoint its declaration did not name, but the difference has to be seen)."""
    _, inventory = bundle.api_inventory()
    ledger = inventory.get("observed_ledger") if isinstance(inventory, Mapping) else None
    outside = ledger.get("outside_declared") if isinstance(ledger, Mapping) else None
    count = outside.get("count") if isinstance(outside, Mapping) else None
    if not isinstance(count, int) or isinstance(count, bool) or count <= 0:
        return None

    def calls(kind: str) -> list[Mapping[str, Any]]:
        listed = outside.get(kind)  # not a list in an edited inventory: no call can be named, as in the validation
        return [row for row in listed if isinstance(row, Mapping)] if isinstance(listed, list) else []

    named = [
        *(f"{row.get('method')} {row.get('endpoint')}" for row in calls("graph")),
        *(f"{kind}: {row.get('method')} {row.get('endpoint')}" for kind in ("teams_admin_rest", "sharepoint_admin_rest")
          for row in calls(kind)),
        *(f"{row.get('adapter')}: {row.get('command')}" for row in calls("commands")),
    ]
    shown = ", ".join(named[:3])
    more = f" and {count - 3} more" if count > 3 else ""
    return f"{label} observed {count} call(s) outside the declared set ({shown}{more})"


def _describe_incomplete(coverage: Mapping[str, Any]) -> str:
    parts = [f"overall_status={coverage['overall_status']}"]
    parts.extend(f"{row['collector']}={row['status']}" for row in coverage["incomplete_collectors"])
    return ", ".join(parts)


def _require_coverage(coverage: dict[str, Any], label: str, *, allow_partial: bool) -> list[str]:
    """Raise unless the run's collectors completed; return warnings for accepted gaps."""
    if not coverage["completed_collectors"]:
        raise GateInputError(
            "no_completed_collectors",
            f"{label} has no completed collector, so its findings are not evidence of anything",
            coverage=coverage,
        )
    if coverage["complete"]:
        return []
    detail = _describe_incomplete(coverage)
    if not allow_partial:
        raise GateInputError(
            "incomplete_coverage",
            f"{label} did not complete every collector ({detail}); fix the gaps or pass --allow-partial",
            coverage=coverage,
        )
    return [f"{label} is partial and was accepted by --allow-partial ({detail})"]


def _verified_run(
    run_dir: str | Path,
    label: str,
    *,
    bundle: RunBundle | None = None,
    expect_manifest_sha256: str | None = None,
) -> tuple[RunBundle, dict[str, Any], list[dict[str, Any]], dict[str, Any], list[str]]:
    """Contract, hash manifest, findings and coverage for one run, raising ``GateInputError`` on the first problem.

    The contract carries the recomputed validation and, under ``integrity``, the hash manifest check. The
    last element is the warnings the checks accept (a legacy bundle without a manifest, files added later).
    ``expect_manifest_sha256`` is checked first and, when it matches, recorded under ``integrity``.
    """
    bundle = bundle or _open_run(run_dir, label)
    expected = _verify_expected_digest(bundle, label, expect_manifest_sha256) if expect_manifest_sha256 else None
    contract = _verify_contract(bundle, label)
    integrity, warnings = _verify_integrity(bundle, label)
    if expected:
        integrity = {**integrity, "expected_manifest_sha256": expected, "expected_manifest_sha256_matched": True}
    rows = _verify_findings(bundle, label)
    coverage = _assess_coverage(bundle)
    section_warning = _section_gap_warning(label, coverage["section_gaps"])
    if section_warning:
        warnings = [*warnings, section_warning]
    outside_warning = _outside_declared_warning(bundle, label)
    if outside_warning:
        warnings = [*warnings, outside_warning]
    return bundle, {**contract, "integrity": integrity}, rows, coverage, warnings


@guarded_operation
def gate_findings(
    *, run_dir: str, fail_on: str, allow_partial: bool = False, expect_manifest_sha256: str | None = None
) -> dict[str, object]:
    current_context().bind_run(run_dir)
    threshold, threshold_rank = _threshold(fail_on)
    context = {"fail_on": threshold, "run_dir": str(run_dir)}
    try:
        bundle, contract, rows, coverage, run_warnings = _verified_run(
            run_dir, "run", expect_manifest_sha256=expect_manifest_sha256
        )
        warnings = [*run_warnings, *_require_coverage(coverage, "run", allow_partial=allow_partial)]
    except GateInputError as error:
        return _blocked(error, **context)
    for status_warning in (_unbacked_status_warning("run", rows), _expired_status_warning("run", rows)):
        if status_warning:
            warnings.append(status_warning)

    counts_by_severity = {key: 0 for key in SEVERITY_RANKS}
    accepted_by_severity = {key: 0 for key in SEVERITY_RANKS}
    triggered: list[dict[str, object]] = []
    stale_accepted: list[dict[str, object]] = []
    closed_count = 0
    accepted_count = 0
    for row in rows:
        state = _status_class(row)
        severity = _severity(row)
        if state == "closed":
            closed_count += 1
            continue
        if state == "accepted":
            accepted_count += 1
            if severity in accepted_by_severity:
                accepted_by_severity[severity] += 1
            continue
        if severity in counts_by_severity:
            counts_by_severity[severity] += 1
        if SEVERITY_RANKS.get(severity, 0) >= threshold_rank:
            if _is_expired_claim(row):
                # Accepted or closed on a waiver that has lapsed: open again, and reported as what it is.
                entry = _brief(row, reason=_expired_reason(row), expires_on=_expiry_text(row))
                stale_accepted.append(entry)
            else:
                entry = _brief(row, reason="open")
            triggered.append(entry)

    accepted_summary = accepted_risk_summary(rows)
    warnings.extend(accepted_summary["warnings"])
    # A run that fails anyway says so; one that would pass must not, while an answer that could fail it is withheld.
    withheld = [] if triggered else _withheld_at_threshold(bundle, threshold_rank)
    if withheld:
        return _blocked(_withheld_error(withheld, "run"), **context, coverage=coverage, warnings=warnings)
    return {
        "pass": not triggered,
        "status": "pass" if not triggered else "fail",
        **context,
        "counts_by_severity": counts_by_severity,
        "counts_at_or_above_threshold": len(triggered),
        "threshold_findings": triggered,
        "accepted_count": accepted_count,
        "accepted_by_severity": accepted_by_severity,
        "stale_accepted_risk_count_at_or_above_threshold": len(stale_accepted),
        "closed_count": closed_count,
        "unbacked_status_count": len(_unbacked_status_rows(rows)),
        "expired_waiver_status_count": len(_expired_status_rows(rows)),
        "accepted_risk_summary": accepted_summary,
        "contract": contract,
        # The windows the run's rules were judged with, so a later run with a laxer one is visible.
        "rule_parameters": recorded_rule_parameters(bundle.manifest()),
        "coverage": coverage,
        "warnings": warnings,
    }


def _withheld_at_threshold(bundle: RunBundle, threshold_rank: int) -> list[Withheld]:
    """The answers the run withheld because of the Conditional Access policy plans, at or above the threshold."""
    return [
        item for item in withheld_rules(NormalizedSections(bundle))
        if item.severity is not None and severity_rank(item.severity) >= threshold_rank
    ]


def _withheld_error(withheld: list[Withheld], label: str) -> GateInputError:
    """A withheld answer is missing evidence: a finding at the threshold may be among what was not judged."""
    named = ", ".join(f"{item.rule_id} ({item.severity})" for item in withheld)
    return GateInputError(
        "incomplete_coverage",
        f"{label} withheld {len(withheld)} answer(s) at or above the threshold because of the Conditional Access policy "
        f"plans: {named}. Plan rules are not judged: review the enabled rules in the Microsoft Entra admin center, or "
        "let the audit identity read the plans and run again. --allow-partial does not accept a withheld answer",
        withheld_answers=[{"rule_id": item.rule_id, "severity": item.severity, "policy_plans": item.state} for item in withheld],
    )


def _index(rows: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    index: dict[str, dict[str, Any]] = {}
    for row in rows:
        key = str(row.get("id") or row.get("rule_id") or "")
        if key:
            index[key] = row
    return index


def _verify_run_order(baseline: RunBundle, current: RunBundle) -> None:
    """Raise unless the current run was created, or last resumed, after the baseline.

    With the runs swapped, or one run given twice, a new finding reads resolved or persisting and the gate would pass.
    Two runs may share a run id (a pipeline that reuses a run name), so only the times decide.
    """
    manifests = {"baseline": baseline.manifest(), "current": current.manifest()}
    before, after = (last_session_started(manifest) for manifest in manifests.values())
    if before is None or after is None:
        label = "baseline run" if before is None else "current run"
        raise GateInputError("run_order_invalid", f"{label} records no readable created_utc or resumed_utc, so the order of the runs is unknown")
    if after <= before:
        same = after == before
        raise GateInputError(
            "run_order_invalid",
            "the current run was created at the same time as the baseline; pass two different runs"
            if same else "the current run is older than the baseline; check that the two run directories are not swapped",
            **{
                f"{side}_{field}": time.isoformat()
                for side, manifest in manifests.items()
                for field in ("created_utc", "resumed_utc")
                if (time := _parse_utc(manifest.get(field))) is not None
            },
        )


@guarded_operation
def gate_drift(
    *,
    baseline_run_dir: str,
    current_run_dir: str,
    fail_on: str,
    allow_partial: bool = False,
    expect_baseline_manifest_sha256: str | None = None,
    expect_current_manifest_sha256: str | None = None,
) -> dict[str, object]:
    current_context().bind_run(baseline_run_dir)
    current_context().bind_run(current_run_dir)
    threshold, threshold_rank = _threshold(fail_on)
    context = {"fail_on": threshold, "baseline_run_dir": str(baseline_run_dir), "current_run_dir": str(current_run_dir)}
    ids = CustomerIds()
    try:
        baseline_bundle = _open_run(baseline_run_dir, "baseline run")
        baseline_manifest = baseline_bundle.manifest()
        ids = compare_customer_ids([baseline_manifest])
        current_bundle = _open_run(current_run_dir, "current run")
        ids = compare_customer_ids([baseline_manifest, current_bundle.manifest()])
        # A run that is not the one its digest names is refused before the runs are read or compared.
        for bundle, label, expected in (
            (baseline_bundle, "baseline run", expect_baseline_manifest_sha256),
            (current_bundle, "current run", expect_current_manifest_sha256),
        ):
            if expected:
                _verify_expected_digest(bundle, label, expected)
    except GateInputError as error:
        return ids.scrub_legacy_output(_blocked(error, **context))
    try:
        tenant_context = require_same_tenant_runs([baseline_run_dir, current_run_dir])
    except ValueError as exc:
        return {"pass": False, "status": "blocked", "code": "tenant_guard", "reason": str(exc)}
    try:
        _, baseline_contract, baseline_rows, baseline_coverage, baseline_warnings = _verified_run(
            baseline_run_dir, "baseline run", bundle=baseline_bundle, expect_manifest_sha256=expect_baseline_manifest_sha256
        )
        _, current_contract, current_rows, current_coverage, current_warnings = _verified_run(
            current_run_dir, "current run", bundle=current_bundle, expect_manifest_sha256=expect_current_manifest_sha256
        )
        _verify_run_order(baseline_bundle, current_bundle)
        baseline_time = _evaluated_at(baseline_manifest)
        baseline_day = baseline_time.date() if baseline_time else None
        warnings = [
            *baseline_warnings,
            *current_warnings,
            *_require_coverage(baseline_coverage, "baseline run", allow_partial=allow_partial),
            *_require_coverage(current_coverage, "current run", allow_partial=allow_partial),
        ]
        for label, rows, on_day in (("baseline run", baseline_rows, baseline_day), ("current run", current_rows, None)):
            for status_warning in (_unbacked_status_warning(label, rows), _expired_status_warning(label, rows, today=on_day)):
                if status_warning:
                    warnings.append(status_warning)
        baseline_done = set(baseline_coverage["completed_collectors"])
        current_done = set(current_coverage["completed_collectors"])
        parity = {
            "baseline_completed": sorted(baseline_done),
            "current_completed": sorted(current_done),
            "lost": sorted(baseline_done - current_done),
            "gained": sorted(current_done - baseline_done),
        }
        if parity["lost"]:
            message = f"current run completed fewer collectors than the baseline (lost: {', '.join(parity['lost'])})"
            if not allow_partial:
                raise GateInputError(
                    "collector_parity_lost", f"{message}; rerun with the same scope or pass --allow-partial",
                    collector_parity=parity,
                )
            warnings.append(f"{message}; accepted by --allow-partial")
    except GateInputError as error:
        return ids.scrub_legacy_output(_blocked(error, **context))

    baseline_manifest, current_manifest = baseline_bundle.manifest(), current_bundle.manifest()
    versions = product_versions(baseline_manifest, current_manifest)
    if versions["warning"]:
        warnings.append(versions["warning"])
    # The windows each run's rules were judged with. A vanished finding is only resolved when the later
    # run used the same or a stricter window; a laxer window (or one nobody recorded) hides the same object.
    parameters = (recorded_rule_parameters(baseline_manifest), recorded_rule_parameters(current_manifest))
    parameter_changes = changed_rule_parameters(*parameters)
    if parameter_changes:
        warnings.append(
            "rule parameters differ between the runs ("
            + ", ".join(f"{row['parameter']} {row['baseline']} -> {row['current']}" for row in parameter_changes)
            + "); findings that vanished under a larger window or a different emergency-access list are not resolved"
        )
    current_index = _index(current_rows)
    baseline_index = match_renamed_findings(_index(baseline_rows), current_index)

    # The baseline's release did not have the rule, so its finding is no regression of the tenant.
    newly_assessed_keys: list[str] = []
    new_keys: list[str] = []
    for key, row in current_index.items():
        if key not in baseline_index:
            target = newly_assessed_keys if rule_only_in(str(row.get("rule_id") or ""), current_manifest, baseline_manifest) else new_keys
            target.append(key)
    # A finding that the baseline withheld, because it could not read the policy plans, is not one the tenant gained since.
    baseline_sections = NormalizedSections(baseline_bundle)
    hidden = {key: hidden_by_plans(baseline_sections, current_index[key]) for key in new_keys}
    hidden = {key: f"rule_inputs:{reason}" for key, reason in hidden.items() if reason}
    new_keys = [key for key in new_keys if key not in hidden]
    if hidden:
        warnings.append(
            f"{len(hidden)} finding(s) were withheld in the baseline because it did not read the Conditional Access policy "
            "plans; they are listed under newly_assessed and do not fail the drift gate (auditex gate judges the current "
            "run on its own)"
        )
    if newly_assessed_keys:
        warnings.append(
            f"{len(newly_assessed_keys)} finding(s) come from rules the baseline's Auditex version did not have; they are "
            "listed under newly_assessed and do not fail the drift gate (auditex gate judges the current run on its own)"
        )
    persisting_keys = [key for key in current_index if key in baseline_index]
    resolved_keys: list[str] = []
    not_reassessed: list[dict[str, object]] = []
    later = LaterRun(baseline_manifest, current_bundle, current_rows)
    for key in baseline_index:
        if key in current_index:
            continue
        reason = later.gap(baseline_index[key])
        if reason is None:
            resolved_keys.append(key)
        else:
            not_reassessed.append({"id": key, **_summary_fields(baseline_index[key]), "reason": reason})

    new_above_threshold: list[dict[str, object]] = []
    new_accepted: list[dict[str, object]] = []
    reactivated_above_threshold: list[dict[str, object]] = []
    worsened_above_threshold: list[dict[str, object]] = []
    state_transitions: list[dict[str, object]] = []
    for key in new_keys:
        row = current_index[key]
        if _status_class(row) != "open":
            new_accepted.append(_brief(row, status=str(row.get("status") or "").lower()))
        elif _is_expired_claim(row):
            continue  # open again, and reported below with the other lapsed waivers
        elif SEVERITY_RANKS.get(_severity(row), 0) >= threshold_rank:
            new_above_threshold.append(_brief(row))

    for key in persisting_keys:
        baseline_row = baseline_index[key]
        current_row = current_index[key]
        from_status = _finding_text(baseline_row, "status") or "open"
        to_status = _finding_text(current_row, "status") or "open"
        if from_status != to_status:
            state_transitions.append(
                {
                    "id": current_row.get("id") or baseline_row.get("id") or key,
                    "rule_id": current_row.get("rule_id") or baseline_row.get("rule_id"),
                    "severity": _severity(current_row if current_row.get("severity") else baseline_row),
                    "title": current_row.get("title") or baseline_row.get("title"),
                    "collector": current_row.get("collector") or baseline_row.get("collector"),
                    "from_status": from_status,
                    "to_status": to_status,
                }
            )
        before, after = _severity(baseline_row), _severity(current_row)
        after_rank = SEVERITY_RANKS.get(after, 0)
        # A current finding with an expired waiver is reported in the stale-acceptance section.
        if after_rank < threshold_rank or _is_expired_claim(current_row):
            continue
        current_status = _status_class(current_row)
        if _status_class(baseline_row, today=baseline_day) == "accepted" and current_status != "accepted":
            reactivated_above_threshold.append({
                **_brief(current_row), "id": current_row.get("id") or key, "from_status": from_status, "to_status": to_status,
            })
        elif current_status == "open" and after_rank > SEVERITY_RANKS.get(before, 0):
            worsened_above_threshold.append({**_brief(current_row), "id": current_row.get("id") or key, "severity_before": before})

    if worsened_above_threshold:
        warnings.append(
            f"{len(worsened_above_threshold)} finding(s) present in both runs rose in severity to or above the threshold, "
            "which fails the gate: "
            + ", ".join(f"{row['id']} {row['severity_before']} -> {row['severity']}" for row in worsened_above_threshold)
        )
    accepted_summary = accepted_risk_summary(current_rows)
    warnings.extend(accepted_summary["warnings"])
    # Accepted or closed on a waiver that has expired: open again, whichever status value claims it.
    stale_accepted_above_threshold = [
        {
            **_brief(row, reason=_expired_reason(row)),
            "expires_on": _expiry_text(row),
            "days_until_expiry": (waiver_expiry(row) - date.today()).days if waiver_expiry(row) else None,
        }
        for row in current_rows
        if _is_expired_claim(row) and SEVERITY_RANKS.get(_severity(row), 0) >= threshold_rank
    ]

    passed = not (
        new_above_threshold or reactivated_above_threshold or stale_accepted_above_threshold or worsened_above_threshold
    )
    # An answer the current run withheld can hold a new finding, unless the baseline already had it open at that severity.
    # One that was accepted there could fail the gate as reactivated, and one that was closed was no open gap.
    withheld = [
        item for item in _withheld_at_threshold(current_bundle, threshold_rank)
        if not any(
            str(row.get("rule_id")) == item.rule_id and severity_rank(_severity(row)) >= severity_rank(item.severity)
            for row in baseline_rows if _status_class(row, today=baseline_day) == "open" and not _is_expired_claim(row, today=baseline_day)
        )
    ] if passed else []
    if withheld:
        return ids.scrub_legacy_output(_blocked(
            _withheld_error(withheld, "current run"), **context,
            coverage={"baseline": baseline_coverage, "current": current_coverage}, warnings=warnings,
        ))
    return ids.scrub_legacy_output({
        "pass": passed,
        "status": "pass" if passed else "fail",
        "fail_on": threshold,
        "baseline_run_dir": str(baseline_run_dir),
        "current_run_dir": str(current_run_dir),
        "compare_context": tenant_context,
        "contract": {"baseline": baseline_contract, "current": current_contract},
        "coverage": {"baseline": baseline_coverage, "current": current_coverage},
        "rule_parameters": {
            "baseline": parameters[0],
            "current": parameters[1],
            "changed": parameter_changes,
        },
        "product_versions": {"baseline": versions["baseline"], "current": versions["current"]},
        "collector_parity": parity,
        "newly_assessed": [
            *({"id": key, **_summary_fields(current_index[key]), "reason": "rule_not_in_baseline"} for key in newly_assessed_keys),
            *({"id": key, **_summary_fields(current_index[key]), "reason": reason} for key, reason in hidden.items()),
        ],
        "newly_assessed_count": len(newly_assessed_keys) + len(hidden),
        "new": [{"id": key, **_summary_fields(current_index[key])} for key in new_keys],
        "resolved": [{"id": key, **_summary_fields(baseline_index[key])} for key in resolved_keys],
        "not_reassessed": not_reassessed,
        "persisting": [{"id": key} for key in persisting_keys],
        "state_transitions": state_transitions,
        "accepted_risk_summary": accepted_summary,
        "new_count": len(new_keys),
        "resolved_count": len(resolved_keys),
        "not_reassessed_count": len(not_reassessed),
        "persisting_count": len(persisting_keys),
        "new_accepted_count": len(new_accepted),
        "new_accepted": new_accepted,
        "new_count_at_or_above_threshold": len(new_above_threshold),
        "new_at_or_above_threshold": new_above_threshold,
        "reactivated_count_at_or_above_threshold": len(reactivated_above_threshold),
        "reactivated_at_or_above_threshold": reactivated_above_threshold,
        "worsened_count_at_or_above_threshold": len(worsened_above_threshold),
        "worsened_at_or_above_threshold": worsened_above_threshold,
        "stale_accepted_risk_count_at_or_above_threshold": len(stale_accepted_above_threshold),
        "stale_accepted_risks_at_or_above_threshold": stale_accepted_above_threshold,
        "warnings": warnings,
    })
