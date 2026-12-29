from __future__ import annotations

import json
import os
from collections import ChainMap
from collections.abc import Iterable, Iterator, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from azure_tenant_audit.baselines import (
    _SIGNIN_ACTIVITY_RULES,
    _breach_domain_inputs_gap,
    _findings_unevaluated_rules,
    _licence_limited_collectors,
    rule_inputs_gap,
    rule_judged_on_inputs,
    unmet_rule_collectors,
)
from azure_tenant_audit.breach import coverage_checks, is_breach_rule, mail, window_days
from azure_tenant_audit.breach._build import AUDIT_SPAN_TOLERANCE, records
from azure_tenant_audit.breach.conditional_access import _policies, _relevant
from azure_tenant_audit.bundle_integrity import (
    integrity_failed,
    manifest_digest_problem,
    normalize_digest,
)
from azure_tenant_audit.citations import build_citation_summary, dedupe_citations
from azure_tenant_audit.collection_gaps import section_name
from azure_tenant_audit.conditional_access_plans import hidden_by_plans
from azure_tenant_audit.diffing import (
    MalformedRunEvidence,
    diff_run_directories,
    finding_status,
    shared_finding_drift,
)
from azure_tenant_audit.rule_parameters import (
    RulePresence,
    recorded_product_version,
    recorded_rule_parameters,
    rule_parameter_gap,
)
from azure_tenant_audit.run_files import read_run_file
from azure_tenant_audit.tenant_identity import canonical_tenant_uuid

from .google_workspace.customer_id import CustomerIds, legacy_google_customer_ids
from .reporting import markdown_inline
from .run_bundle import RunBundle


def _parse_utc(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    normalized = value.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        try:
            parsed = datetime.strptime(value, "%Y%m%d_%H%M%S").replace(tzinfo=UTC)
        except ValueError:
            return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    try:
        return parsed.astimezone(UTC)
    except OverflowError:
        return None


def last_session_started(manifest: Mapping[str, Any]) -> datetime | None:
    """When the session that finished a run began: its last resume, else its creation.

    ``created_utc`` of a resumed run stays the date of its first session, so it says how old the oldest evidence is and
    not when the run was judged or which of two runs is the later one.
    """
    return _parse_utc(manifest.get("resumed_utc") or manifest.get("created_utc"))


def _run_metadata(run_dir: Path, expected_digest: str | None = None) -> dict[str, Any]:
    bundle = RunBundle(run_dir)
    metadata = bundle.metadata()
    resumed = bundle.manifest().get("resumed_utc")
    if resumed:
        metadata["resumed_utc"] = resumed
    metadata["_ordered_at"] = last_session_started(metadata)
    metadata["_bundle"] = bundle  # with what it has parsed, for the finding delta of each pair the run is in
    metadata["verification"] = run_verification(bundle, expected_digest)
    return metadata


def _require_run_dirs(run_dirs: list[Path]) -> None:
    """Refuse a path that is not a run: missing, not a directory, or without ``run-manifest.json`` (R132)."""
    for position, run_dir in enumerate(run_dirs, start=1):
        if not run_dir.is_dir():
            raise ValueError(f"run {position} ({run_dir}) is not a run directory")
        if not (run_dir / "run-manifest.json").is_file():
            raise ValueError(f"run {position} ({run_dir}) has no run-manifest.json")


def _expected_digests(run_dirs: list[Path], expected: Mapping[str, str] | None) -> list[str | None]:
    """The expected ``bundle-hashes.json`` digest of each run, in order; a digest naming no compared run is an error.

    A digest that silently matched nothing would leave its run unchecked, so it raises ``ValueError``.
    """
    if not expected:
        return [None] * len(run_dirs)
    resolved = [os.path.realpath(run_dir) for run_dir in run_dirs]
    digests: list[str | None] = [None] * len(run_dirs)
    for run_dir, digest in expected.items():
        wanted = normalize_digest(digest)
        key = os.path.realpath(run_dir)
        if key not in resolved:
            raise ValueError(f"an expected manifest digest names {run_dir}, which is not one of the runs being compared")
        for position, candidate in enumerate(resolved):
            if candidate == key:
                digests[position] = wanted
    return digests


def _tenant_gate(runs: list[dict[str, Any]]) -> dict[str, Any]:
    platforms = [run.get("platform") or "m365" for run in runs]
    same_platform = len(set(platforms)) <= 1
    tenant_ids = [
        (canonical_tenant_uuid(run.get("tenant_id")) or run.get("tenant_id"))
        if platform == "m365" else None
        for run, platform in zip(runs, platforms, strict=False)
    ]
    tenant_names = [run.get("tenant_name") for run in runs]
    identities = [run.get("tenant_identity") or {} for run in runs]
    verified = bool(runs) and all(identity.get("status") == "verified" for identity in identities)
    context: dict[str, Any] = {
        "same_tenant": False,
        "same_platform": same_platform,
        "gate": "same_tenant_required" if same_platform else "same_platform_required",
        "tenant_key": None,
        "platform_key": platforms[0] if same_platform and platforms else None,
        "identity_basis": "unknown",
        "identity_verified": verified,
        "legacy_fallback": False,
        "unknown_identity_count": sum(identity.get("status") != "verified" for identity in identities),
    }
    if any(identity.get("status") == "conflict" for identity in identities):
        return {**context, "gate": "tenant_identity_conflict", "identity_basis": "conflict", "identity_verified": False}
    established_uuids = {canonical_tenant_uuid(value) for value, platform in zip(tenant_ids, platforms, strict=False) if platform == "m365"}
    established_uuids.discard(None)
    if same_platform and len(established_uuids) > 1:
        return {**context, "gate": "tenant_id_mismatch", "identity_basis": "conflicting_tenant_ids", "identity_verified": False}

    def matched(key: Any, basis: str, *, fallback: bool = False) -> dict[str, Any]:
        return {
            **context,
            "same_tenant": True,
            "gate": "same_tenant" if same_platform else "same_platform_required",
            "tenant_key": key,
            "identity_basis": basis,
            "legacy_fallback": fallback,
        }

    if tenant_ids and all(tenant_ids) and len(set(tenant_ids)) == 1:
        return matched(tenant_ids[0], "verified_tenant_id" if verified else "legacy_tenant_id", fallback=not verified)
    # A display name is only a legacy fallback when known immutable IDs do not
    # contradict each other. Different tenants can have the same display name.
    known_tenant_ids = {tenant_id for tenant_id in tenant_ids if tenant_id}
    domains = [str(run.get("workspace_domain") or identity.get("domain") or "").lower() for run, identity in zip(runs, identities, strict=False)]
    if len(known_tenant_ids) <= 1:
        if len({domain for domain in domains if domain}) > 1:
            return {**context, "identity_basis": "different_domain_aliases"}
        if domains and all(domains) and len(set(domains)) == 1:
            return matched(domains[0], "domain_alias", fallback=True)
        if tenant_names and all(tenant_names) and len(set(tenant_names)) == 1:
            return matched(tenant_names[0], "legacy_tenant_name", fallback=True)
    return context


def compare_customer_ids(runs: Iterable[Mapping[str, Any]]) -> CustomerIds:
    return CustomerIds(*(value for run in runs for value in legacy_google_customer_ids(run).values))


def require_same_tenant_runs(run_dirs: Iterable[str | Path]) -> dict[str, Any]:
    """Shared identity guard for finding-only consumers such as drift gates."""
    runs = [RunBundle(run_dir).metadata() for run_dir in run_dirs]
    context = _tenant_gate(runs)
    if context["gate"] != "same_tenant":
        raise ValueError(f"refusing to compare runs: {context['gate']}")
    return compare_customer_ids(runs).scrub_legacy_output(context)


def _sort_runs(runs: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Dated runs in time order (run id breaks a tie), then undated runs in the order the caller gave them.

    A resumed run counts from its last resume (see ``last_session_started``).

    A run id says nothing about when a run was made, so undated runs are never ordered by it (R132).
    """
    return sorted(
        list(runs),
        key=lambda item: (
            item.get("_ordered_at") is None,
            item.get("_ordered_at") or datetime.max.replace(tzinfo=UTC),
            str(item.get("run_id") or item.get("path") or "") if item.get("_ordered_at") is not None else "",
        ),
    )


def _blocked_diff(left_run: dict[str, Any], right_run: dict[str, Any], reason: str) -> dict[str, Any]:
    context = _tenant_gate([left_run, right_run])
    return {
        "left_run": _public_run(left_run),
        "right_run": _public_run(right_run),
        "status": "blocked",
        "reason": reason,
        "compare_context": {**context, "gate": reason},
        "summary": {"added": 0, "removed": 0, "changed": 0, "object_kinds": 0},
        "changes": {},
        "compared_files": [],
        "citations": [
            {"artifact_path": "run-manifest.json", "reason": "Run identity and compare gate for blocked comparison."}
        ],
        "citation_summary": build_citation_summary(
            [{"artifact_path": "run-manifest.json", "reason": "Run identity and compare gate for blocked comparison."}]
        ),
        "evidence_missing": [],
    }


def _public_run(run: dict[str, Any]) -> dict[str, Any]:
    payload = dict(run)
    payload.pop("_ordered_at", None)
    payload.pop("_bundle", None)
    return payload


def _run_bundle(run: Mapping[str, Any]) -> RunBundle | None:
    held = run.get("_bundle")
    if isinstance(held, RunBundle):
        return held
    return RunBundle(Path(str(run["path"]))) if run.get("path") else None


def _compare_pair(
    left_run: dict[str, Any],
    right_run: dict[str, Any],
    *,
    allow_cross_tenant: bool,
    classic: bool,
) -> dict[str, Any]:
    context = _tenant_gate([left_run, right_run])
    if not context["same_platform"]:
        return _blocked_diff(left_run, right_run, "same_platform_required")
    if context["gate"] in {"tenant_identity_conflict", "tenant_id_mismatch"}:
        return _blocked_diff(left_run, right_run, context["gate"])
    same_tenant = context["same_tenant"]
    if not same_tenant and not allow_cross_tenant:
        return _blocked_diff(left_run, right_run, "same_tenant_required")
    for side, run in (("baseline", left_run), ("current", right_run)):
        problem = (run.get("verification") or {}).get("problem")
        if problem:
            # A run whose hash manifest or recorded contract fails is not the bundle that was finalized.
            return _blocked_diff(left_run, right_run, f"run_unverified:{side}:{problem}")
    try:
        diff = diff_run_directories(left_run["path"], right_run["path"], classic=classic, finding_drift=False)
    except MalformedRunEvidence as exc:
        # A regular normalised artifact that is not a JSON object cannot be compared; the pair is blocked, as an edited
        # sealed bundle is, rather than the comparison failing.
        side = "baseline" if os.path.realpath(exc.run_dir) == os.path.realpath(left_run["path"]) else "current"
        return _blocked_diff(left_run, right_run, f"run_evidence_malformed:{side}")
    for side, run in (("baseline", left_run), ("current", right_run)):
        # A finding artifact that cannot be read holds unknown findings, not none: reading it as empty would call every
        # baseline finding resolved (or every later one new), so the pair is blocked and says which run it was.
        bundle = _run_bundle(run)
        if bundle is not None and bundle.unreadable_finding_source():
            return _blocked_diff(left_run, right_run, f"run_evidence_malformed:{side}")
    delta, shared = _finding_delta_and_drift(left_run, right_run)
    diff["drift_summary"] = _reassessed_drift_summary(shared, delta)
    # The markdown renders this snapshot, so it gives the same answer as the JSON even if the evidence changes later.
    diff["finding_delta"] = delta
    diff["left_run"] = _public_run(left_run)
    diff["right_run"] = _public_run(right_run)
    diff["status"] = "ok"
    diff["reason"] = None
    diff["compare_context"] = {
        **context,
        "same_tenant": same_tenant,
        "same_platform": True,
        "gate": "same_tenant" if same_tenant else "allow_cross_tenant",
        "tenant_name": left_run.get("tenant_name"),
        "tenant_id": left_run.get("tenant_id"),
        "platform": left_run.get("platform") or "m365",
    }
    return diff


def _reassessed_drift_summary(drift: Mapping[str, Any], delta: Mapping[str, Any]) -> dict[str, Any]:
    """The drift of the findings both runs raised (``shared_finding_drift``), with new, resolved and not reassessed findings taken from ``build_finding_delta``.

    The object diff only sees which findings are present; a finding absent from the later run is resolved only
    when the later run reassessed it (R054, R015), so JSON, MCP and the markdown give one answer.
    """
    summary = dict(drift)
    new = [str(row["key"]) for row in delta.get("new") or []]
    newly_assessed = [str(row["key"]) for row in delta.get("newly_assessed") or []]
    resolved = [str(row["key"]) for row in delta.get("resolved") or []]
    not_reassessed = [str(row["key"]) for row in delta.get("not_reassessed") or []]
    summary.update(
        {
            "new_findings": new,
            "resolved_findings": resolved,
            "not_reassessed_findings": not_reassessed,
            "newly_assessed_findings": newly_assessed,
            "newly_assessed": [dict(row) for row in delta.get("newly_assessed") or []],
            "newly_assessed_count": len(newly_assessed),
            "not_reassessed": [dict(row) for row in delta.get("not_reassessed") or []],
            "new_count": len(new),
            "resolved_count": len(resolved),
            "not_reassessed_count": len(not_reassessed),
            "resolution_basis": "reassessed",
            "verification": dict(delta.get("verification") or {}),
        }
    )
    summary["notification_recommended"] = bool(
        new
        or newly_assessed
        or summary.get("worsened_findings")
        or summary.get("reactivated_accepted_risks")
        or int(summary.get("stale_accepted_risk_count") or 0) > 0
    )
    return summary


def diff_two_runs(
    run_a: str | Path,
    run_b: str | Path,
    *,
    classic: bool = False,
    allow_cross_tenant: bool = False,
    expect_manifest_sha256: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Diff ``run_b`` against ``run_a`` in the order given, through the same gates as ``compare_runs``.

    The tenant gate, the bundle verification and the reassessment check all apply: a pair of different tenants or
    an edited bundle is blocked, and a finding gone from ``run_b`` because its collector did not complete there is
    ``not_reassessed``, not resolved.
    """
    paths = [Path(run_a), Path(run_b)]
    _require_run_dirs(paths)
    digests = _expected_digests(paths, expect_manifest_sha256)
    left, right = (_run_metadata(path, digest) for path, digest in zip(paths, digests, strict=True))
    result = _compare_pair(left, right, allow_cross_tenant=allow_cross_tenant, classic=classic)
    result.setdefault("run_a", str(paths[0]))
    result.setdefault("run_b", str(paths[1]))
    return compare_customer_ids([left, right]).scrub_legacy_output(result)


def compare_run_directories(
    run_dirs: Iterable[str | Path],
    *,
    allow_cross_tenant: bool = False,
    classic: bool = False,
    expect_manifest_sha256: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Compare the runs in time order.

    ``expect_manifest_sha256`` maps a run directory to the SHA-256 of its ``bundle-hashes.json``, received
    separately. A run whose manifest has another digest, or none, is unverified
    (``expected_manifest_sha256_mismatch``) and no comparison involving it calls a finding resolved.
    """
    paths = [Path(run_dir) for run_dir in run_dirs]
    _require_run_dirs(paths)
    digests = _expected_digests(paths, expect_manifest_sha256)
    runs = [_run_metadata(path, digest) for path, digest in zip(paths, digests, strict=False)]
    ordered_runs = _sort_runs(runs)
    compare_context = _tenant_gate(ordered_runs)
    ordered_runs_public = [_public_run(run) for run in ordered_runs]

    timeline: list[dict[str, Any]] = []
    for position, run in enumerate(ordered_runs_public):
        timeline.append(
            {
                "position": position,
                **run,
            }
        )

    def ordered_pair(left_run: dict[str, Any], right_run: dict[str, Any]) -> dict[str, Any]:
        # A run without a creation time cannot be placed in time, so it never silently becomes the baseline or the
        # current run (R132). That holds for two undated runs too: the caller's argument order is not a time order.
        if left_run.get("_ordered_at") is None or right_run.get("_ordered_at") is None:
            return _blocked_diff(left_run, right_run, "run_created_utc_missing")
        return _compare_pair(left_run, right_run, allow_cross_tenant=allow_cross_tenant, classic=classic)

    adjacent_diffs: list[dict[str, Any]] = [
        ordered_pair(left_run, right_run) for left_run, right_run in zip(ordered_runs, ordered_runs[1:], strict=False)
    ]

    if len(ordered_runs) == 2:
        # The first and the last run are the one adjacent pair.
        baseline_diff = adjacent_diffs[0]
    elif len(ordered_runs) > 2:
        baseline_diff = ordered_pair(ordered_runs[0], ordered_runs[-1])
    else:
        baseline_diff = _blocked_diff(
            ordered_runs[0] if ordered_runs else {},
            ordered_runs[0] if ordered_runs else {},
            "needs_at_least_two_runs",
        )

    citations = dedupe_citations(
        [{"artifact_path": "run-manifest.json", "reason": "Run identity and ordering for compared runs."}]
        + [
            dict(row)
            for diff in [*adjacent_diffs, baseline_diff]
            for row in diff.get("citations") or []
            if isinstance(row, dict)
        ]
    )
    evidence_missing = sorted(
        {
            str(item)
            for diff in [*adjacent_diffs, baseline_diff]
            for item in diff.get("evidence_missing") or []
            if str(item)
        }
    )

    return compare_customer_ids(runs).scrub_legacy_output({
        "runs": ordered_runs_public,
        "timeline": timeline,
        "adjacent_diffs": adjacent_diffs,
        "baseline_diff": baseline_diff,
        "compare_context": compare_context,
        "classic": classic,
        "citations": citations,
        "citation_summary": build_citation_summary(citations),
        "evidence_missing": evidence_missing,
    })


def compare_runs(
    run_dirs: Iterable[str | Path],
    *,
    allow_cross_tenant: bool = False,
    classic: bool = False,
    expect_manifest_sha256: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    return compare_run_directories(
        run_dirs,
        allow_cross_tenant=allow_cross_tenant,
        classic=classic,
        expect_manifest_sha256=expect_manifest_sha256,
    )


_SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")


def _severity(row: dict[str, Any]) -> str:
    text = str(row.get("severity") or row.get("risk_rating") or "info").strip().lower()
    return text if text in _SEVERITY_ORDER else "info"


def _finding_key(row: dict[str, Any]) -> str:
    return str(row.get("id") or f"{row.get('rule_id')}:{','.join(str(item) for item in row.get('affected_objects') or [])}")


def _risk_snapshot(run: dict[str, Any], findings: list[dict[str, Any]]) -> dict[str, Any]:
    risk = run.get("risk") if isinstance(run.get("risk"), dict) else {}
    if risk.get("grade") is not None:
        return {"grade": risk.get("grade"), "score": risk.get("score")}
    from azure_tenant_audit.findings import build_risk_rollup

    rollup = build_risk_rollup(findings)
    return {"grade": rollup.get("grade"), "score": rollup.get("score")}


class NormalizedSections(Mapping[str, Any]):
    """The sections of a run's ``normalized/`` folder, each read the first time it is asked for.

    Baseline alignment judges a rule from these sections (verdicts, the administrator set, sign-in
    data), so comparing two runs reads the later run the same way. A section the run did not write
    is absent, which a rule that needs it reports as an input gap.
    """

    def __init__(self, bundle: RunBundle) -> None:
        self._bundle = bundle
        self._cache: dict[str, Any] = {}
        self._first_inbox_lookup: tuple[tuple[str, str], list[dict[str, Any]]] | None = None
        self._inbox_by_key: dict[tuple[str, str], list[dict[str, Any]]] | None = None

    def __getitem__(self, name: str) -> Any:
        if name not in self._cache:
            value: Any = None
            path = self._bundle.path(f"normalized/{name}.json")
            try:
                value = json.loads(read_run_file(self._bundle.run_dir, path.relative_to(self._bundle.run_dir)).decode("utf-8"))
            except (OSError, ValueError, RecursionError):
                value = None
            self._cache[name] = value
        if self._cache[name] is None:
            raise KeyError(name)
        return self._cache[name]

    def __iter__(self) -> Iterator[str]:
        folder = self._bundle.path("normalized")
        return iter(sorted(path.stem for path in folder.glob("*.json"))) if folder.is_dir() else iter(())

    def __len__(self) -> int:
        return sum(1 for _ in self)

    def inbox_rules(self, rows: list[Any], wanted: tuple[str, str]) -> list[dict[str, Any]]:
        if self._inbox_by_key is None:
            first = self._first_inbox_lookup
            if first is None:
                matches = [row for row in rows if isinstance(row, dict) and _inbox_rule_key(row) == wanted]
                self._first_inbox_lookup = (wanted, matches)
                return matches
            if first[0] == wanted:
                return first[1]
            # A single requested rule needs no index. Repeated lookups of different rules share one index for this run.
            self._inbox_by_key = {}
            for row in rows:
                if isinstance(row, dict):
                    self._inbox_by_key.setdefault(_inbox_rule_key(row), []).append(row)
            self._first_inbox_lookup = None
        return self._inbox_by_key.get(wanted, [])


# Google Workspace rules whose verdict also needs collectors beyond the finding's own, and the snapshot
# status that decides whether the evidence was there. The Microsoft 365 rule maps in baselines.py know no
# ``google.*`` rule, so a Google finding that vanished because its inputs went unknown would read resolved.
_GOOGLE_TWO_STEP_COLLECTORS = ("google_directory", "google_policies")
_GOOGLE_EXTERNAL_PRINCIPAL_RULES = frozenset(
    {
        "google.group_external_member",
        "google.gmail_external_forwarding",
        "google.gmail_external_forwarding_address_ready",
        "google.gmail_filter_external_forwarding",
        "google.gmail_hidden_forwarding_filter",
        "google.gmail_external_send_as",
        "google.gmail_external_delegate",
        "google.drive_external_permission",
        "google.drive_domain_permission",
        "google.calendar_external_acl",
        "google.calendar_domain_acl",
    }
)


def _snapshot_value(snapshot: Mapping[str, Any] | None, key: str) -> Any:
    if snapshot is None:
        return None
    try:
        section = snapshot["snapshot"]
    except KeyError:
        return None
    return section.get(key) if isinstance(section, Mapping) else None


def google_reassessment_gap(
    rule_id: str, coverage: Mapping[str, Mapping[str, Any]], snapshot: Mapping[str, Any] | None
) -> str | None:
    """Why a vanished Google Workspace finding cannot be called resolved, or ``None``.

    The 2-step verification rules read the organisation policy (``google_policies`` placed with the
    ``google_directory`` org units): both collectors must have completed and the policy status must be
    known. The external-principal rules do not run when the internal domains are unknown. Without the
    later run's snapshot a rule with an input check is not reassessed.
    """
    if "_2sv_" in rule_id:
        for name in _GOOGLE_TWO_STEP_COLLECTORS:
            row = coverage.get(name)
            if row is None:
                return f"rule_collector_not_run:{name}"
            if not row["complete"]:
                return f"rule_collector_{row['status']}:{name}"
        status = _snapshot_value(snapshot, "two_step_policy_status")
        if status is None:
            return "rule_inputs:two_step_policy_not_collected"
        if str(status) == "unknown":
            return "rule_inputs:two_step_policy_unknown"
    elif rule_id in _GOOGLE_EXTERNAL_PRINCIPAL_RULES:
        row = coverage.get("google_directory")
        if row is None:
            return "rule_collector_not_run:google_directory"
        if not row["complete"]:
            return f"rule_collector_{row['status']}:google_directory"
        status = _snapshot_value(snapshot, "internal_domains_status")
        if status is None:
            return "rule_inputs:internal_domains_not_collected"
        if str(status) == "unknown":
            return "rule_inputs:internal_domains_unknown"
    return None


def unevaluated_rules(rows: Iterable[Mapping[str, Any]]) -> dict[str, str]:
    """Rule id -> why the run could not judge it, from the run's own ``google.evidence_unknown`` findings.

    An accepted or closed one counts too: accepting that a field is missing does not bring the evidence back.
    """
    return _findings_unevaluated_rules(rows)


def _chromeos_baseline_gap(
    finding: Mapping[str, Any], snapshot: Mapping[str, Any] | None, baseline_rows: list[dict[str, Any]],
) -> str | None:
    rule = "google.chromeos_device_past_aue"
    if finding.get("rule_id") != rule:
        return None
    from .google_workspace.findings import _parse_google_time

    reason = "rule_inputs:evidence_not_returned:chromeos_auto_update_expiration"
    device = str(finding.get("id") or "").removeprefix(f"{rule}:")
    section = snapshot.get("google_chromeos_devices") if snapshot is not None else None
    devices = section.get("records") if isinstance(section, Mapping) else None
    if device and isinstance(devices, list):
        for row in devices:
            if isinstance(row, dict) and device == str(row.get("id") or row.get("key") or ""):
                inactive = str(row.get("status") or "").strip().lower() in {"deprovisioned", "disabled", "inactive"}
                return reason if not inactive and _parse_google_time(row.get("auto_update_expiration")) is None else None
    # A legacy run may only name the devices with missing expiry evidence in its coverage finding.
    objects = finding.get("affected_objects")
    if not isinstance(objects, list) or not any(isinstance(item, str) for item in objects):
        return None
    wanted = {item for item in objects if isinstance(item, str)}
    for row in baseline_rows:
        facts = row.get("returned_value")
        affected = row.get("affected_objects")
        if (row.get("rule_id") == "google.evidence_unknown" and isinstance(facts, Mapping)
                and facts.get("check") == "chromeos_auto_update_expiration" and isinstance(affected, list)
                and any(isinstance(item, str) and item in wanted for item in affected)):
            return reason
    return None


def rule_coverage(bundle: RunBundle) -> dict[str, dict[str, Any]]:
    """``RunBundle.collector_coverage`` with the collectors that only a licence kept partial marked ``licence_limited``.

    Baseline alignment counts such a collector as read for every rule that does not need the refused section, so a
    comparison has to do the same or it contradicts the baseline tables of the same run.
    """
    coverage = bundle.collector_coverage()
    _, ledger = bundle.coverage_ledger()
    rows = ledger.get("records") if isinstance(ledger, Mapping) else None
    for name in _licence_limited_collectors(rows if isinstance(rows, list) else []):
        if name in coverage:
            coverage[name] = {**coverage[name], "licence_limited": True}
    return coverage


def _evaluated_at(manifest: Mapping[str, Any]) -> datetime | None:
    """The instant a run judged its rules at: its recorded ``as_of``, else the end of the run."""
    as_of = _parse_utc(manifest.get("as_of"))
    if as_of is not None:
        return as_of
    # ``duration_seconds`` is the length of the last session, and that session judged the rules on all the evidence.
    started, duration = last_session_started(manifest), manifest.get("duration_seconds")
    if started is None or isinstance(duration, bool) or not isinstance(duration, (int, float)):
        return started
    try:
        return started + timedelta(seconds=duration)
    except (OverflowError, ValueError):
        return started


def _evidence_overlaps(baseline: Mapping[str, Any], later: Mapping[str, Any]) -> bool:
    """Whether a resumed later run can hold evidence that is older than the baseline's.

    What it carried from its first session was read before the baseline, so a finding it does not raise can be one that
    appeared in between.
    """
    if not later.get("resumed_utc"):
        return False
    first, before = _parse_utc(later.get("created_utc")), last_session_started(baseline)
    return first is None or before is None or first <= before


def _breach_coverage_gaps(manifest: Mapping[str, Any], sections: Mapping[str, Any]) -> dict[str, str]:
    """Breach rule id -> why the run could not judge it, from the coverage checks the breach sweep uses.

    A refused or short audit read is kept out of the collector's status, so only these checks show it.
    """
    provider = "m365"
    if manifest.get("platform") == "google_workspace":
        from .google_workspace import breach_rules  # noqa: F401  (registers the Google checks)

        provider = "gws"
    now, days = _evaluated_at(manifest) or datetime.now(UTC), window_days(recorded_rule_parameters(manifest))
    found: dict[str, str] = {}
    for check in coverage_checks(provider):
        gaps, partials = check(sections, window_days=days, now=now)
        found.update({**partials, **gaps})
    return found


# Breach rules judged on when something happened -> the finding fields that hold that time; the first one set counts.
# The change itself can still be in place when the time has left the window. ``None``: the finding holds no single time
# that decides it (a creation or a grant, or several authorisations), so while its object is there it is never called
# resolved.
_BREACH_EVENT_TIMES: dict[str, tuple[tuple[str, str], ...] | None] = {
    "breach.domain_added_recent": (("evidence", "activity_time"),),
    "breach.domain_federation_changed": (("evidence", "activity_time"),),
    "breach.consent_granted_recent": (("evidence", "activity_time"),),
    "breach.federated_credential_added": (("evidence", "activity_time"),),
    "breach.partner_added_recent": (("evidence", "activity_time"),),
    "breach.first_party_sp_credential": (("returned_value", "start_date_time"),),
    "breach.sp_credential_added": (("returned_value", "start_date_time"),),
    "breach.privileged_app_credential_added": (("returned_value", "start_date_time"),),
    "breach.app_credential_added": (("evidence", "activity_time"), ("returned_value", "start_date_time")),
    "breach.ca_exclusion_recent": (("returned_value", "modified"), ("returned_value", "created")),
    "google.breach_dwd_client_authorized": (("returned_value", "authorised_at"),),
    "google.breach_super_admin_recent": None,
    "google.breach_token_authorize_spread": None,
}
_BREACH_CREDENTIAL_SECTIONS = {
    "breach.first_party_sp_credential": "service_principal_credential_objects",
    "breach.sp_credential_added": "service_principal_credential_objects",
    "breach.privileged_app_credential_added": "application_credential_objects",
    "breach.app_credential_added": "application_credential_objects",
}
_SUPER_ADMIN_RULE = "google.breach_super_admin_recent"


def _breach_object_gone(rule_id: str, finding: Mapping[str, Any], sections: Mapping[str, Any]) -> bool:
    """Whether the later run shows that the credential, exclusion or super admin a breach finding named is gone."""
    evidence = finding.get("evidence") if isinstance(finding.get("evidence"), Mapping) else {}
    if rule_id in _BREACH_CREDENTIAL_SECTIONS:
        object_id, key_id = evidence.get("object_id"), evidence.get("key_id")
        if not object_id or not key_id:
            return False
        return not any(
            isinstance(credential, Mapping) and credential.get("key_id") == key_id
            for record in records(sections, _BREACH_CREDENTIAL_SECTIONS[rule_id]) or []
            if record.get("id") == object_id
            for kind in ("password_credentials", "key_credentials")
            for credential in record.get(kind) or []
        )
    if rule_id == "breach.ca_exclusion_recent":
        policy_id = evidence.get("id")
        return bool(policy_id) and not any(
            policy.get("id") == policy_id and _relevant(policy) for policy in _policies(sections) or []
        )
    if rule_id == _SUPER_ADMIN_RULE:
        name = str(finding.get("id") or "").removeprefix(f"{_SUPER_ADMIN_RULE}:")
        return bool(name) and not any(
            user.get("is_admin") is True and name in (str(user.get("id")), str(user.get("primary_email") or "").lower())
            for user in records(sections, "google_users") or []
        )
    return False


def _event_time(rule_id: str, finding: Mapping[str, Any]) -> datetime | None:
    """When the event that a breach finding is about happened, as the finding records it."""
    holders = [(finding.get(part), name) for part, name in _BREACH_EVENT_TIMES.get(rule_id) or ()]
    return next((_parse_utc(holder[name]) for holder, name in holders if isinstance(holder, Mapping) and holder.get(name)), None)


def _breach_window_gap(
    finding: Mapping[str, Any], manifest: Mapping[str, Any], sections: Mapping[str, Any]
) -> str | None:
    """Why a vanished breach finding only shows that time passed, or ``None``.

    These rules look back a fixed number of days, so an old event leaves the window while the credential, the
    federation or the consent it added is still there. The finding is resolved when the later run shows the object is
    gone, or when its window still holds the time and the rule no longer raises it.
    """
    rule_id = str(finding.get("rule_id") or "")
    if rule_id not in _BREACH_EVENT_TIMES or _breach_object_gone(rule_id, finding, sections):
        return None
    moment, now = _event_time(rule_id, finding), _evaluated_at(manifest)
    if moment and now:
        start = now - timedelta(days=window_days(recorded_rule_parameters(manifest)))
        if start + AUDIT_SPAN_TOLERANCE <= moment <= now + AUDIT_SPAN_TOLERANCE:
            return None
    return "breach_window_moved"


_DOMAIN_SECTIONS = {"dns_posture.": "dns_posture_objects", "google.dns_": "google_dns_posture"}


def _own_domain_only(finding: Mapping[str, Any], snapshot: Mapping[str, Any] | None) -> Mapping[str, Any] | None:
    """``snapshot`` with the record of the domain that a DNS finding is about alone, when the run has one.

    Baseline alignment asks whether a rule could judge every domain. A finding is about one: whether it is resolved, or
    new, depends on whether that domain was judged (it may take no mail in one of the runs), not on another domain.
    """
    rule_id, objects = str(finding.get("rule_id") or ""), finding.get("affected_objects")
    section = next((name for prefix, name in _DOMAIN_SECTIONS.items() if rule_id.startswith(prefix)), None)
    if snapshot is None or section is None or not isinstance(objects, list) or len(objects) != 1:
        return snapshot
    payload, domain = snapshot.get(section), str(objects[0]).casefold()
    rows = payload.get("records") if isinstance(payload, Mapping) else None
    own = [row for row in rows if isinstance(row, dict) and str(row.get("domain") or "").casefold() == domain] if isinstance(rows, list) else []
    return ChainMap({section: {**payload, "records": own}}, snapshot) if own else snapshot  # type: ignore[arg-type, dict-item]


_INBOX_RULE_CHECKS = frozenset({
    "mailbox_forwarding.external_inbox_rule", "mailbox_forwarding.hide_from_user",
    mail.FORWARD_AND_HIDE, mail.OBSCURE_NAME, mail.DELETES_SECURITY_SENDER,
})


def _inbox_rule_key(row: Mapping[str, Any]) -> tuple[str, str]:
    return str(row.get("user_id")).casefold(), str(row.get("rule_id"))


def _own_inbox_rule_only(finding: Mapping[str, Any], snapshot: Mapping[str, Any] | None) -> Mapping[str, Any] | None:
    """The run's sections with only the inbox rule that a finding is about, or with none when the run does not hold it.

    What is unknown about a rule in another mailbox says nothing about this one: neither that the finding is resolved nor
    that it was there before. Whether the mailbox itself was read is a question of its own (``_MailboxReads``).
    """
    if snapshot is None or str(finding.get("rule_id") or "") not in _INBOX_RULE_CHECKS:
        return snapshot
    payload, user, _, rest = snapshot.get(mail.SECTION), *str(finding.get("id") or "").partition(":")[2].partition(":")
    wanted = (user.casefold(), rest.rpartition(":")[0])
    rows = payload.get("records") if isinstance(payload, Mapping) else None
    own = []
    if isinstance(rows, list):
        if isinstance(snapshot, NormalizedSections):
            own = snapshot.inbox_rules(rows, wanted)
        else:
            own = [row for row in rows if isinstance(row, dict) and _inbox_rule_key(row) == wanted]
    return ChainMap({mail.SECTION: {**(payload if isinstance(payload, Mapping) else {}), "records": own}}, snapshot)  # type: ignore[arg-type, dict-item]


def _inbox_rule_breach_gap(rule_id: str, own: Mapping[str, Any]) -> str | None:
    """Why a breach check could not judge the one inbox rule that ``own`` holds."""
    now = datetime.now(UTC)  # neither check looks at a time
    return {**mail.coverage(own, now=now, window_days=1)[0], **mail.security_sender_coverage(own, now=now, window_days=1)[0]}.get(rule_id)


# What a rule needs before it can pass, but not before it can raise its finding: a baseline without it could have raised a
# finding that only the later run has, so that finding is new. Open federation shows in the organisation-wide setting alone,
# and a broad default sharing link in the older setting alone.
_GAPS_OF_THE_PASS_ONLY = frozenset({
    "rule_inputs:federation_user_policies_not_read",
    "rule_inputs:sharing_settings_disagree:default_sharing_link_type",
    "rule_inputs:sharing_setting_unusable:default_sharing_link_type",
})


def reassessment_gap(
    finding: dict[str, Any],
    coverage: dict[str, dict[str, Any]],
    snapshot: Mapping[str, Any] | None = None,
    *,
    parameters: tuple[Mapping[str, Any] | None, Mapping[str, Any] | None] | None = None,
    unevaluated: Mapping[str, str] | None = None,
    raised: bool = False,
) -> str | None:
    """Why a finding that is gone from a later run cannot be called resolved, or ``None``.

    A finding is only resolved when its own collector and every collector its rule reads
    completed in the later run, and the inputs its rule needs were known there. If any collector
    was blocked, partial, not run, or unknown, the finding was not reassessed: a rule that reads
    role assignments cannot be judged without them. The same goes for a rule whose inputs went
    unknown in the later run (an administrator set or an MFA verdict that could not be established):
    its finding vanished because the evidence did, not because the problem was fixed. ``snapshot``
    is the later run's normalized sections; without it, a rule that has an input check is not
    reassessed. ``parameters`` is the (baseline, later) pair of ``rule_parameters`` the two runs
    recorded: a rule judged with a larger window in the later run, or whose window one of the runs did
    not record, cannot be called resolved. A collector marked ``licence_limited`` (``rule_coverage``) counts as in
    baseline alignment: ``identity`` as read for every rule but the sign-in rules, ``identity_governance`` as not
    applicable. ``unevaluated`` is ``unevaluated_rules`` of the later run: a rule whose
    field Google did not return there was not judged for every object.

    ``raised`` asks the other question, whether the run of ``snapshot`` could have raised a finding that it does not
    hold. The policy plans are needed for a pass, and stand in the way of a finding only where they withheld it
    (``hidden_by_plans``).
    """
    collector = str(finding.get("collector") or "")
    if not collector:
        return "collector_unknown"
    row = coverage.get(collector)
    if row is None:
        return "collector_not_run"
    rule_id = str(finding.get("rule_id") or "")
    limited = {name for name, item in coverage.items() if item.get("licence_limited")}
    complete = {name for name, item in coverage.items() if item["complete"]} | (limited & {"identity"})
    not_applicable = {name for name, item in coverage.items() if item["status"] == "not_applicable"}
    # A rule judged on its own input rows (the Exchange mail protection rules) is reassessed whenever those rows were
    # read, even if another command of its collector was not available; its input check below decides.
    if collector not in complete and not rule_judged_on_inputs(rule_id):
        return f"collector_{row['status']}"
    if not rule_id:
        return None
    unmet = unmet_rule_collectors(
        rule_id,
        complete=complete,
        not_applicable=not_applicable | (limited & {"identity_governance"}),
    )
    if unmet:
        status = coverage[unmet[0]]["status"] if unmet[0] in coverage else "not_run"
        return f"rule_collector_{status}:{unmet[0]}"
    own = _own_inbox_rule_only(finding, _own_domain_only(finding, snapshot))
    inputs = rule_inputs_gap(rule_id, own)
    if not inputs and own is not None and own is not snapshot and is_breach_rule(rule_id):
        inputs = _inbox_rule_breach_gap(rule_id, own)
    if inputs and raised and "policy_plans_" in inputs and own is not None and hidden_by_plans(own, finding) is None:
        inputs = None
    if inputs:
        return f"rule_inputs:{inputs}"
    if "identity" in limited and rule_id in _SIGNIN_ACTIVITY_RULES:
        return "rule_inputs:signin_activity_unavailable"
    if rule_id.startswith("google."):
        google_gap = google_reassessment_gap(rule_id, coverage, snapshot)
        if google_gap:
            return google_gap
    # What a rule could not evaluate somewhere in the tenant says nothing about a domain, or an inbox rule, that was asked
    # on its own record.
    if unevaluated and rule_id in unevaluated and own is snapshot:
        return f"rule_inputs:{unevaluated[rule_id]}"
    if parameters is not None:
        return rule_parameter_gap(rule_id, parameters[0], parameters[1])
    return None


class _MailboxReads:
    """Whose inbox rules a run read, looked up once for all findings.

    A finding on an inbox rule says nothing about a run that did not read the mailbox, though its collector completed: the
    user had no mailbox (no licence, say) or no mail address. A user the directory no longer lists is gone, and the rule too.
    """

    def __init__(self, bundle: RunBundle | None, sections: Mapping[str, Any] | None) -> None:
        self._bundle, self._sections = bundle, sections
        self._reads: dict[str, Any] | None = None
        self._listed: set[str] = set()

    def _load(self) -> dict[str, Any]:
        rows: Any = None
        if self._bundle is not None:
            try:
                rows = json.loads(read_run_file(self._bundle.run_dir, "coverage.json").decode("utf-8"))
            except (OSError, ValueError, RecursionError):
                rows = None
        users = (self._sections or {}).get("users")
        listed = users.get("records") if isinstance(users, Mapping) else None
        self._listed = {str(row.get("id") or "").casefold() for row in listed if isinstance(row, dict)} if isinstance(listed, list) else set()
        return {str(row.get("name")).partition(":")[2].casefold(): row.get("status") for row in rows
                if isinstance(row, dict) and str(row.get("name")).startswith("messageRules:")} if isinstance(rows, list) else {}

    def gap(self, finding: Mapping[str, Any]) -> str | None:
        if str(finding.get("rule_id") or "") not in _INBOX_RULE_CHECKS:
            return None
        if self._reads is None:
            self._reads = self._load()
        user = str(finding.get("id") or "").partition(":")[2].partition(":")[0].casefold()
        unread = self._reads.get(user) == "skipped" or (bool(self._reads) and user not in self._reads and user in self._listed)
        return "rule_inputs:mailbox_not_read" if unread else None


def _unread_audit_gap(finding: Mapping[str, Any], manifest: Mapping[str, Any], sections: Mapping[str, Any] | None) -> str | None:
    """Why a baseline could not have raised a finding on an event from before its end: it read nothing of the audit log. A
    log that was read for a part of the time stops no finding, and an event from after the baseline is new in any case."""
    rule_id, ended = str(finding.get("rule_id") or ""), _evaluated_at(manifest)
    moment = _event_time(rule_id, finding)
    if sections is None or moment is None or ended is None or moment > ended:
        return None
    if _breach_domain_inputs_gap(sections) != "breach_audit_not_assessed":
        return None
    reason = _breach_coverage_gaps(manifest, sections).get(rule_id)
    return f"rule_inputs:{reason}" if reason else None


def _section_gap(finding: Mapping[str, Any], manifest: Mapping[str, Any]) -> str | None:
    """A finding on a read that did not finish is not resolved while the other run names the same section as a gap: a
    collector that is complete apart from that section raises no finding for it."""
    collector = str(finding.get("collector") or "")
    if not str(finding.get("rule_id") or "").startswith("collector.issue."):
        return None
    section = section_name(str(finding.get("id") or "").removeprefix(f"{collector}:"))
    surfaces = manifest.get("coverage_gaps")
    for surface in surfaces if isinstance(surfaces, list) else []:
        gaps = surface.get("section_gaps") if isinstance(surface, Mapping) else None
        for gap in gaps if isinstance(gaps, list) else []:
            if isinstance(gap, Mapping) and (gap.get("collector"), gap.get("section")) == (collector, section):
                return f"section_gap:{gap.get('reason')}"
    return None


class LaterRun:
    """The later run of a pair, read once, to say why a baseline finding it does not raise is not resolved.

    ``auditex compare`` and ``auditex gate-drift`` both ask it, so that they give one answer.
    """

    def __init__(self, baseline: Mapping[str, Any], bundle: RunBundle | None, rows: list[dict[str, Any]]) -> None:
        self._manifest = bundle.manifest() if bundle else {}
        self._rule_presence = RulePresence(baseline, self._manifest)
        self._coverage = rule_coverage(bundle) if bundle else {}
        self._sections = NormalizedSections(bundle) if bundle else None
        self._parameters = (recorded_rule_parameters(baseline), recorded_rule_parameters(self._manifest))
        self._unevaluated = unevaluated_rules(rows)
        self._breach_checked = False
        self._mailboxes = _MailboxReads(bundle, self._sections)
        self._overlaps = _evidence_overlaps(baseline, self._manifest)

    def gap(self, finding: dict[str, Any]) -> str | None:
        rule_id = str(finding.get("rule_id") or "")
        if self._rule_presence.only_in_baseline(rule_id):
            return "rule_not_in_current"
        if self._overlaps:
            return "run_evidence_overlaps"
        if is_breach_rule(rule_id) and self._sections is not None and not self._breach_checked:
            self._unevaluated.update(_breach_coverage_gaps(self._manifest, self._sections))
            self._breach_checked = True
        gap = reassessment_gap(
            finding, self._coverage, self._sections, parameters=self._parameters, unevaluated=self._unevaluated
        )
        if gap is None and self._sections is not None:
            gap = _breach_window_gap(finding, self._manifest, self._sections)
        return gap or self._mailboxes.gap(finding) or _section_gap(finding, self._manifest)

    def is_new_rule(self, rule_id: str) -> bool:
        return self._rule_presence.only_in_current(rule_id)


# Findings whose id a release changed -> the ids they have now. Each is one finding for the whole tenant.
_TENANT_FINDING_IDS: dict[str, tuple[str, ...]] = {
    "ca.break_glass_exclusion_missing": ("conditional_access:ca_break_glass_exclusion:tenant",),
    "onedrive.external_sharing_enabled": ("onedrive_posture:tenant:external_sharing_enabled",),
    "teams.external_federation_open": (
        "teams_policy:Global:external_federation_open",
        "teams_policy:tenantFederationConfiguration:Global:external_federation_open",
    ),
    "google.user_2sv_not_enrolled": ("google.user_2sv_not_enrolled:organisation",),
    "google.user_2sv_not_enforced": ("google.user_2sv_not_enforced:organisation",),
    "google.stale_user": ("google.stale_user:organisation",),
    "google.never_logged_in_user": ("google.never_logged_in_user:organisation",),
}


def _own_finding(row: Mapping[str, Any]) -> bool:
    """Whether a finding is about one administrator (``google.stale_user``), who keeps a finding of their own."""
    returned = row.get("returned_value")
    return isinstance(returned, Mapping) and returned.get("privileged") is True


def match_renamed_findings(
    baseline: Mapping[str, dict[str, Any]], current: Mapping[str, dict[str, Any]]
) -> dict[str, dict[str, Any]]:
    """``baseline`` with a finding whose id a release changed filed under the id the current run gives it.

    Without this an unchanged exposure reads resolved under its old id and new under its current one. Several old
    findings that became one tenant finding are represented by the most severe of them.
    """
    matched = dict(baseline)
    for rule_id, ids in _TENANT_FINDING_IDS.items():
        now = next((key for key in ids if key in current and key not in baseline), None)
        if now is None:
            continue
        old = [
            key for key, row in baseline.items()
            if row.get("rule_id") == rule_id and key not in current and not _own_finding(row)
        ]
        if not old:
            continue
        matched[now] = min((baseline[key] for key in old), key=lambda row: _SEVERITY_ORDER.index(_severity(row)))
        for key in old:
            del matched[key]
    return matched


def product_versions(baseline: Mapping[str, Any], current: Mapping[str, Any]) -> dict[str, str | None]:
    """The Auditex version of each run, and a warning when they differ or one is not known."""
    before, after = recorded_product_version(baseline), recorded_product_version(current)
    warning = None
    if before is None or after is None:
        side = "either run" if before is None and after is None else "the baseline run" if before is None else "the current run"
        warning = (
            f"the Auditex version of {side} is not recorded; a finding that is new or gone can come from a different "
            "release instead of a change in the tenant"
        )
    elif before != after:
        warning = (
            f"the runs were made by different Auditex versions ({before} and {after}); a finding that is new or gone "
            "can come from a changed rule instead of a change in the tenant"
        )
    return {"baseline": before, "current": after, "warning": warning}


def run_verification(bundle: RunBundle, expected_digest: str | None = None) -> dict[str, Any]:
    """Whether a run is the bundle that was finalized: its hash manifest and its recorded contract.

    ``problem`` is ``expected_manifest_sha256_mismatch`` (the manifest is not the one the caller was sent the
    digest of, or is missing), ``bundle_integrity_mismatch``, ``bundle_integrity_invalid`` or
    ``contract_invalid`` when the run cannot be trusted as written, else ``None``. A bundle finalized before
    the hash manifest existed reads ``absent`` (unverified, not a problem); one finalized under the contract
    that writes it and found without it is ``invalid``. Comparison does not recompute the structural
    validation; ``auditex gate-drift`` does.
    """
    integrity = bundle.integrity()
    _, validation = bundle.validation()
    recorded_invalid = isinstance(validation, Mapping) and validation.get("valid") is False
    problem: str | None = None
    digest_problem = manifest_digest_problem(integrity, expected_digest)
    if digest_problem:
        problem = "expected_manifest_sha256_mismatch"
    elif integrity_failed(integrity):
        problem = f"bundle_integrity_{integrity.get('status')}"
    elif recorded_invalid or bundle.manifest().get("contract_status") == "invalid":
        problem = "contract_invalid"
    result: dict[str, Any] = {"integrity": integrity.get("status"), "problem": problem}
    if expected_digest:
        result["expected_manifest_sha256"] = normalize_digest(expected_digest)
        result["expected_manifest_sha256_matched"] = digest_problem is None
    return result


def build_finding_delta(left_run: dict[str, Any], right_run: dict[str, Any]) -> dict[str, Any]:
    """Summarise findings that are new, resolved, not reassessed, or changed between two runs.

    See ``_finding_delta_and_drift``.
    """
    return _finding_delta_and_drift(left_run, right_run)[0]


def _finding_delta_and_drift(
    left_run: dict[str, Any], right_run: dict[str, Any], *, include_rename_matches: bool = False,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """The finding delta, and the drift of the findings both runs raised, from one reading of the findings.

    A finding that is absent from the later run is ``resolved`` only if its collector
    completed there, its rule's inputs were known and it was judged with the same or a stricter
    window (for a breach rule, one that still holds the event); otherwise it is ``not_reassessed`` with a
    ``reason``. A finding only the later run has is ``new`` only if the baseline could have raised it: its
    release had the rule, its collector completed there, its inputs were known and the baseline's window was
    no larger; otherwise it is ``newly_assessed``. When either run fails
    ``run_verification`` (its hash manifest or recorded contract), no finding is called resolved.
    """
    left_bundle = _run_bundle(left_run)
    left_rows = left_bundle.finding_rows() if left_bundle else []
    right_bundle = _run_bundle(right_run)
    right_rows = right_bundle.finding_rows() if right_bundle else []
    verification = {
        # A run that came out of ``compare_runs`` already carries its verification (with any expected digest).
        "baseline": left_run.get("verification")
        or (run_verification(left_bundle) if left_bundle else {"integrity": None, "problem": None}),
        "current": right_run.get("verification")
        or (run_verification(right_bundle) if right_bundle else {"integrity": None, "problem": None}),
    }
    unverified = next(
        (f"run_unverified:{side}:{item['problem']}" for side, item in verification.items() if item["problem"]), None
    )
    left_manifest = left_bundle.manifest() if left_bundle else {}
    right_manifest = right_bundle.manifest() if right_bundle else {}
    parameters = (recorded_rule_parameters(left_manifest), recorded_rule_parameters(right_manifest))
    later = LaterRun(left_manifest, right_bundle, right_rows)
    left_coverage = rule_coverage(left_bundle) if left_bundle else {}
    left_sections = NormalizedSections(left_bundle) if left_bundle else None
    right = {_finding_key(row): row for row in right_rows}
    left = match_renamed_findings({_finding_key(row): row for row in left_rows}, right)

    def _summary(row: dict[str, Any]) -> dict[str, Any]:
        return {
            "key": _finding_key(row),
            "id": row.get("id"),
            "rule_id": row.get("rule_id"),
            "severity": _severity(row),
            "status": row.get("status"),
            "title": row.get("title"),
        }

    new: list[dict[str, Any]] = []
    newly_assessed: list[dict[str, Any]] = []
    baseline_mailboxes = _MailboxReads(left_bundle, left_sections)
    for key in sorted(set(right) - set(left)):
        # R133: a finding the baseline could not have raised (its collector or its rule's inputs were missing there)
        # is newly assessed, not a regression. A baseline that recorded no coverage at all assessed nothing, as a later
        # run without coverage reassesses nothing on the resolved side.
        # The later run is the reference here: a baseline that judged the rule with a larger window (or a window
        # either run did not record) could not have raised a finding the later, stricter window did.
        if later.is_new_rule(str(right[key].get("rule_id") or "")):
            gap: str | None = "rule_not_in_baseline"
        else:
            gap = reassessment_gap(
                right[key], left_coverage, left_sections, parameters=(parameters[1], parameters[0]), raised=True,
            )
            gap = (gap or baseline_mailboxes.gap(right[key]) or _chromeos_baseline_gap(right[key], left_sections, left_rows)
                   or _unread_audit_gap(right[key], left_manifest, left_sections) or _section_gap(right[key], left_manifest))
            if gap in _GAPS_OF_THE_PASS_ONLY:
                gap = None
        # A finding that names no collector gives no evidence either way about the baseline; it stays new.
        if gap is None or gap == "collector_unknown":
            new.append(_summary(right[key]))
        else:
            newly_assessed.append({**_summary(right[key]), "reason": gap})
    resolved: list[dict[str, Any]] = []
    not_reassessed: list[dict[str, Any]] = []
    for key in sorted(set(left) - set(right)):
        gap = unverified or later.gap(left[key])
        if gap is None:
            resolved.append(_summary(left[key]))
        else:
            not_reassessed.append({**_summary(left[key]), "reason": gap})
    # The changed findings and the drift summary's worsened, improved and status transitions are one classification
    # of the same rows, so the JSON, MCP and markdown agree whichever artifact (report pack or legacy findings) held them.
    shared = shared_finding_drift(left, right, severity_of=_severity)
    changed: list[dict[str, Any]] = []
    for key in sorted(set(left) & set(right)):
        before, after = left[key], right[key]
        if _severity(before) != _severity(after) or finding_status(before) != finding_status(after):
            changed.append(
                {
                    **_summary(after),
                    "severity_before": _severity(before),
                    "status_before": before.get("status"),
                }
            )
    delta = {
        "new": new,
        "newly_assessed": newly_assessed,
        "resolved": resolved,
        "not_reassessed": not_reassessed,
        "changed": changed,
        "verification": verification,
        "product_versions": product_versions(left_manifest, right_manifest),
        "risk_before": _risk_snapshot(left_run, left_rows),
        "risk_after": _risk_snapshot(right_run, right_rows),
    }
    if include_rename_matches:
        delta["rename_matches"] = {key: _finding_key(row) for key, row in left.items() if key != _finding_key(row)}
    return delta, shared


def _md(value: Any) -> str:
    # R134: the report's escaper (line breaks, raw HTML, link brackets, cell separators) for tenant-controlled names.
    return markdown_inline(value)


def _run_date(run: Mapping[str, Any]) -> str:
    resumed = run.get("resumed_utc")
    return _md(run.get("created_utc")) + (f", resumed {_md(resumed)}" if resumed else "")


def _severity_counts(rows: list[dict[str, Any]]) -> str:
    counts = {severity: 0 for severity in _SEVERITY_ORDER}
    for row in rows:
        counts[_severity(row)] += 1
    parts = [f"{severity} {count}" for severity, count in counts.items() if count]
    return ", ".join(parts) if parts else "none"


_RUN_SIDE_WORDS = {"later": "later run", "baseline": "baseline run"}


def reason_text(code: Any, *, side: str = "later") -> str:
    """A short plain-language cause for a ``not_reassessed`` or ``newly_assessed`` reason code (R135)."""
    text = str(code or "")
    run = _RUN_SIDE_WORDS.get(side, "later run")
    head, _, detail = text.partition(":")
    if text == "collector_unknown":
        cause = "The finding names no collector"
    elif text == "collector_not_run":
        cause = f"The finding's collector did not run in the {run}"
    elif text.startswith("collector_"):
        cause = f"The finding's collector did not complete in the {run} ({text.removeprefix('collector_')})"
    elif head.startswith("rule_collector_"):
        status = head.removeprefix("rule_collector_")
        verb = "did not run" if status == "not_run" else f"did not complete ({status})"
        cause = f"Collector {detail}, which the rule reads, {verb} in the {run}"
    elif head == "section_gap":
        cause = f"The same read did not finish in the {run} either ({detail})"
    elif head == "rule_inputs":
        cause = f"An input the rule needs was not known in the {run}"
    elif head.startswith("rule_parameters_"):
        cause = "The rule was judged with different or unrecorded settings in the two runs"
    elif text == "breach_window_moved":
        cause = f"The event is outside the days the {run} looked back over; nothing shows that the change was undone"
    elif text in ("rule_not_in_baseline", "rule_not_in_current"):
        cause = f"The Auditex version of the {run} does not have this rule"
    elif text == "run_evidence_overlaps":
        cause = f"The {run} was resumed, and part of its evidence can be older than the run it is compared with"
    elif head == "run_unverified":
        cause = "A compared run failed its bundle check"
    else:
        cause = text
    return cause


def _finding_table(
    title: str, rows: list[dict[str, Any]], *, changed: bool = False, reason: bool = False, side: str = "later"
) -> list[str]:
    lines = [f"## {title} ({len(rows)})", ""]
    if not rows:
        return lines + ["None.", ""]
    ordered = sorted(rows, key=lambda row: (_SEVERITY_ORDER.index(_severity(row)), str(row.get("id") or "")))

    def finding(row: dict[str, Any]) -> str:
        # The ID stays beside the title, so two findings with one title can be told apart and traced.
        title, ident = row.get("title"), row.get("id")
        return f"{_md(title)} (ID {_md(ident)})" if title and ident and title != ident else _md(title or ident)

    if reason:
        lines += ["| Severity | Finding | Rule | Reason | Cause |", "| --- | --- | --- | --- | --- |"]
        for row in ordered:
            lines.append(
                f"| {_md(row.get('severity'))} | {finding(row)} | {_md(row.get('rule_id'))} | "
                f"{_md(row.get('reason'))} | {_md(reason_text(row.get('reason'), side=side))} |"
            )
    elif changed:
        lines += [
            "| Severity now | Severity before | Status now | Status before | Finding | Rule |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
        for row in ordered:
            lines.append(
                f"| {_md(row.get('severity'))} | {_md(row.get('severity_before'))} | {_md(row.get('status'))} | "
                f"{_md(row.get('status_before'))} | {finding(row)} | {_md(row.get('rule_id'))} |"
            )
    else:
        lines += ["| Severity | Finding | Rule |", "| --- | --- | --- |"]
        for row in ordered:
            lines.append(f"| {_md(row.get('severity'))} | {finding(row)} | {_md(row.get('rule_id'))} |")
    return lines + [""]


def _verification_text(verification: Mapping[str, Mapping[str, Any]]) -> str:
    parts = []
    for side in ("baseline", "current"):
        item = verification.get(side) or {}
        state = item.get("problem") or f"hash manifest {item.get('integrity') or 'unknown'}"
        parts.append(f"{side} {state}")
    text = "; ".join(parts)
    if any((verification.get(side) or {}).get("problem") for side in ("baseline", "current")):
        text += " (no finding is called resolved)"
    return text


def render_compare_markdown(result: dict[str, Any]) -> str:
    """Render a readable before/after summary of the baseline (first vs last) comparison."""
    runs = [row for row in result.get("runs") or [] if isinstance(row, dict)]
    baseline = result.get("baseline_diff") if isinstance(result.get("baseline_diff"), dict) else {}
    context = result.get("compare_context") if isinstance(result.get("compare_context"), dict) else {}
    lines = ["# Auditex Run Comparison", ""]
    if len(runs) < 2:
        return "\n".join(lines + ["At least two runs are needed for a comparison.", ""])
    before, after = runs[0], runs[-1]
    pairs = [row for row in result.get("adjacent_diffs") or [] if isinstance(row, dict)]
    blocked_pairs = [row for row in pairs if row.get("status") == "blocked"] if len(runs) > 2 else []
    compared = {position for index, pair in enumerate(pairs) if pair.get("status") == "ok" for position in (index, index + 1)}
    if baseline.get("status") == "ok":
        compared.update((0, len(runs) - 1))
    if baseline.get("status") == "blocked":
        # The recorded reason comes first: a blocked pair is not a comparison that found nothing.
        code = f" [{_md(baseline.get('code'))}]" if baseline.get("code") else ""
        lines += [f"**Blocked{code}: no comparison was made.** Reason: {_md(baseline.get('reason') or 'not recorded')}", ""]
    lines += [
        f"- Tenant: {_md(context.get('tenant_key') or before.get('tenant_name') or before.get('tenant_id'))}",
        f"- Before: {_md(before.get('run_id') or before.get('path'))} ({_run_date(before)})",
        f"- After: {_md(after.get('run_id') or after.get('path'))} ({_run_date(after)})",
        f"- Runs supplied: {len(runs)}",
        f"- Runs compared: {len(compared)}" + (f" of {len(runs)}" if len(compared) < len(runs) else ""),
        *(
            f"- Not compared: {_md((pair.get('left_run') or {}).get('run_id') or (pair.get('left_run') or {}).get('path'))} and "
            f"{_md((pair.get('right_run') or {}).get('run_id') or (pair.get('right_run') or {}).get('path'))} "
            f"({_md(pair.get('reason') or 'no reason recorded')})"
            for pair in blocked_pairs
        ),
        f"- Tenant identity: {_md(context.get('identity_basis', 'unknown'))} (verified: {str(bool(context.get('identity_verified'))).lower()})",
    ]
    if baseline.get("status") == "blocked":
        lines += [f"- Status: blocked ({_md(baseline.get('reason'))})", ""]
        return "\n".join(lines)
    compared_status = "compared"
    stored = baseline.get("finding_delta")
    delta = stored if isinstance(stored, dict) else build_finding_delta(before, after)
    risk_before, risk_after = delta["risk_before"], delta["risk_after"]
    grade_before, grade_after = risk_before.get("grade") or "unknown", risk_after.get("grade") or "unknown"
    # The arrow is Auditex's own text: escape only the grades, so the terminal shows '->' and not '-&gt;'.
    risk_change = "unchanged" if grade_before == grade_after else f"{_md(grade_before)} -> {_md(grade_after)}"
    summary = baseline.get("summary") if isinstance(baseline.get("summary"), dict) else {}
    versions = delta.get("product_versions") or {}
    not_compared = [row for row in baseline.get("not_compared") or [] if isinstance(row, dict)]
    if (
        grade_before == grade_after and risk_before.get("score") == risk_after.get("score")
        and not not_compared and not any(delta[key] for key in ("new", "resolved", "newly_assessed", "not_reassessed", "changed"))
        and not any(summary.get(key) for key in ("added", "removed", "changed"))
    ):
        compared_status = "compared; no differences found"
    lines += [
        f"- Status: {compared_status}",
        f"- Risk grade: {_md(grade_before)} -> {_md(grade_after)} ({risk_change}; score {_md(risk_before.get('score'))} -> {_md(risk_after.get('score'))})",
        f"- New findings: {len(delta['new'])} ({_severity_counts(delta['new'])})",
        f"- Resolved findings: {len(delta['resolved'])} ({_severity_counts(delta['resolved'])})",
        f"- Newly assessed findings: {len(delta['newly_assessed'])} ({_severity_counts(delta['newly_assessed'])})",
        f"- Not reassessed findings: {len(delta['not_reassessed'])} ({_severity_counts(delta['not_reassessed'])})",
        f"- Changed findings: {len(delta['changed'])} ({_severity_counts(delta['changed'])})",
        f"- Object changes: {_md(summary.get('added', 0))} added, {_md(summary.get('removed', 0))} removed, {_md(summary.get('changed', 0))} changed",
        *(
            f"- Objects not compared: {_md(row.get('count'))} in {_md(row.get('kind'))} are only in the "
            f"{'baseline' if row.get('direction') == 'removed' else 'current'} run, and the {_md(row.get('run_without_evidence'))} "
            f"run did not read them ({_md(row.get('reason'))}); they are not counted as {_md(row.get('direction'))}"
            for row in not_compared
        ),
        "- Run verification: " + _md(_verification_text(delta["verification"])),
        f"- Auditex version: {_md(versions.get('baseline') or 'not recorded')} -> {_md(versions.get('current') or 'not recorded')}"
        + (f" (warning: {_md(versions['warning'])})" if versions.get("warning") else ""),
        "",
    ]
    lines += _finding_table("New findings", delta["new"])
    lines += _finding_table("Newly assessed findings (the baseline run could not assess them)", delta["newly_assessed"], reason=True, side="baseline")
    lines += _finding_table("Resolved findings", delta["resolved"])
    lines += _finding_table("Not reassessed findings", delta["not_reassessed"], reason=True)
    lines += _finding_table("Changed findings", delta["changed"], changed=True)
    return "\n".join(lines)
