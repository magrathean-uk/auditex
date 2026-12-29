from __future__ import annotations

import json
from collections import Counter
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from .citations import build_citation_summary, dedupe_citations
from .effective_admins import ROUTE_ELIGIBLE
from .guarded_io import UnsafeRunFileError
from .run_files import hash_run_file, read_run_file
from .tenant_identity import canonical_tenant_uuid
from .waivers import accepted_risk_summary, is_accepted_status


class MalformedRunEvidence(ValueError):
    """A regular, admitted artifact that the comparison cannot read as evidence."""

    def __init__(self, run_dir: Path, relative: str) -> None:
        super().__init__(f"run artifact {relative} is not readable JSON of its shape")
        self.run_dir = run_dir
        self.relative = relative


def _load_json(run_dir: Path, relative: str) -> dict[str, Any]:
    try:
        payload = json.loads(read_run_file(run_dir, relative).decode("utf-8"))
    except UnsafeRunFileError:
        raise
    except (OSError, ValueError, RecursionError):
        return {}
    return payload if isinstance(payload, dict) else {}


def _load_findings(run_dir: Path) -> list[dict[str, Any]]:
    """The report pack's findings. A pack that is present but not a JSON object with a findings list holds unknown
    findings, not none, so it raises ``MalformedRunEvidence`` rather than reading as a run whose findings all went."""
    relative = "reports/report-pack.json"
    try:
        payload = json.loads(read_run_file(run_dir, relative).decode("utf-8"))
    except FileNotFoundError:
        return []
    except UnsafeRunFileError:
        raise
    except (OSError, ValueError, RecursionError):
        raise MalformedRunEvidence(run_dir, relative) from None
    rows = payload.get("findings", []) if isinstance(payload, dict) else None
    if not isinstance(rows, list):
        raise MalformedRunEvidence(run_dir, relative)
    return [dict(item) for item in rows if isinstance(item, dict)]


_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_VOLATILE_FIELD_NAMES = frozenset(
    {
        "last_sync",
        "last_seen",
        "last_seen_at",
        "last_login_time",
        "last_sign_in",
        "last_sign_in_date_time",
        "approximatelastsignindatetime",
        "created_at",
        "created_utc",
        "created_time",
        "createddatetime",
        "modified_at",
        "modified_time",
        "updated_at",
        "updated_time",
        "lastmodifieddatetime",
        "timestamp",
        "ts_utc",
    }
)
_KIND_VOLATILE_PATHS = {
    "usage_report_objects": frozenset({"report_refresh_date"}),
    "copilot_usage_objects": frozenset({"created"}),
    # The day the end-of-life table was applied; it moves every day without any device changing.
    "device_posture": frozenset({"os_lifecycle_evaluated_on"}),
    # Tenant-wide registration counts copied into every policy: one new user changes them without any policy changing.
    "conditional_access_graph": frozenset(
        {
            "mfa_enforcement.mfa_registration.data",
            "mfa_enforcement.mfa_registration.mfa_not_registered",
            "mfa_enforcement.mfa_registration.mfa_registered",
            "mfa_enforcement.mfa_registration.sampled_users",
            "mfa_enforcement.mfa_enrollment_ratio",
        }
    ),
}


def _finding_key(finding: dict[str, Any]) -> str:
    if finding.get("id"):
        return str(finding["id"])
    affected = finding.get("affected_objects")
    affected_key = ",".join(str(item) for item in affected) if isinstance(affected, list) else ""
    return f"{finding.get('rule_id') or finding.get('title') or 'finding'}:{affected_key}"


def _finding_index(rows: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {_finding_key(item): item for item in rows}


def _field_name_from_path(path: str) -> str:
    name = path.split(".")[-1] if path else ""
    bracket = name.split("[", 1)[0]
    return bracket.strip().lower()


def _is_volatile_path(path: str, *, kind: str | None = None) -> bool:
    normalized_path = path.strip().lower()
    if kind:
        kind_paths = _KIND_VOLATILE_PATHS.get(kind)
        if kind_paths and normalized_path in kind_paths:
            return True
    field_name = _field_name_from_path(path)
    return (
        field_name in _VOLATILE_FIELD_NAMES
        or field_name.endswith("_at")
        or field_name.endswith("_utc")
        or "timestamp" in field_name
        or field_name.endswith("datetime")
    )


def _collect_changed_paths(before: Any, after: Any, *, prefix: str = "") -> list[str]:
    if isinstance(before, dict) and isinstance(after, dict):
        paths: list[str] = []
        for key in sorted(set(before) | set(after)):
            child_prefix = f"{prefix}.{key}" if prefix else str(key)
            if key not in before or key not in after:
                paths.append(child_prefix)
                continue
            paths.extend(_collect_changed_paths(before.get(key), after.get(key), prefix=child_prefix))
        return paths
    if isinstance(before, list) and isinstance(after, list):
        if len(before) != len(after):
            return [prefix or "list"]
        paths: list[str] = []
        for index, (left_item, right_item) in enumerate(zip(before, after, strict=False)):
            child_prefix = f"{prefix}[{index}]" if prefix else f"[{index}]"
            paths.extend(_collect_changed_paths(left_item, right_item, prefix=child_prefix))
        return paths
    if before != after:
        return [prefix or "value"]
    return []


def _collector_statuses(run_dir: Path) -> dict[str, tuple[bool, str]]:
    """Whether each collector the run recorded completed, and its status: the coverage ledger, else ``summary.json``."""
    ledger = _load_json(run_dir, "normalized/coverage_ledger.json")
    statuses: dict[str, tuple[bool, str]] = {}
    for row in ledger.get("records") if isinstance(ledger.get("records"), list) else []:
        if isinstance(row, dict) and row.get("collector"):
            status = str(row.get("coverage_status") or "unknown")
            statuses[str(row["collector"])] = (status.startswith("complete"), status)
    if statuses:
        return statuses
    summary = _load_json(run_dir, "summary.json")
    for row in summary.get("collectors") if isinstance(summary.get("collectors"), list) else []:
        if isinstance(row, dict) and row.get("name"):
            status = str(row.get("status") or "unknown")
            statuses[str(row["name"])] = (status == "ok", status)
    return statuses


def _collector_coverage(run_dir: Path) -> dict[str, bool]:
    """Whether each collector the run recorded completed."""
    return {name: complete for name, (complete, _status) in _collector_statuses(run_dir).items()}


def finding_status(finding: Mapping[str, Any]) -> str:
    """A finding's status as the drift summary compares it: lower case, ``open`` when it records none."""
    return str(finding.get("status") or "open").lower()


def _engine_severity(finding: Mapping[str, Any]) -> str:
    return str(finding.get("severity") or "")


def shared_finding_drift(
    before: Mapping[str, Mapping[str, Any]],
    after: Mapping[str, Mapping[str, Any]],
    *,
    severity_of: Callable[[Mapping[str, Any]], str] = _engine_severity,
) -> dict[str, Any]:
    """The drift of findings both runs raised (worsened, improved, status transitions, reactivated accepted risks)
    and the later run's accepted-risk summary.

    ``before`` and ``after`` index findings by key. ``auditex compare`` passes the rows and severity reading its finding
    delta uses, so the delta's changed findings and this summary come from one classification.
    """
    worsened: list[str] = []
    improved: list[str] = []
    state_transitions: list[dict[str, Any]] = []
    reactivated_accepted_risks: list[dict[str, Any]] = []
    for key in sorted(set(before) & set(after)):
        left, right = before[key], after[key]
        before_rank = _SEVERITY_RANK.get(severity_of(left), -1)
        after_rank = _SEVERITY_RANK.get(severity_of(right), -1)
        if after_rank > before_rank:
            worsened.append(key)
        elif after_rank < before_rank:
            improved.append(key)
        from_status, to_status = finding_status(left), finding_status(right)
        if from_status == to_status:
            continue
        row = {
            "id": right.get("id") or left.get("id") or key,
            "rule_id": right.get("rule_id") or left.get("rule_id"),
            "severity": str(right.get("severity") or left.get("severity") or "medium").lower(),
            "title": right.get("title") or left.get("title"),
            "collector": right.get("collector") or left.get("collector"),
            "from_status": from_status,
            "to_status": to_status,
        }
        state_transitions.append(row)
        if is_accepted_status(from_status) and not is_accepted_status(to_status):
            reactivated_accepted_risks.append(dict(row))
    accepted_summary = accepted_risk_summary([dict(row) for row in after.values()])
    stale_count = int(accepted_summary.get("stale_count") or 0)
    return {
        "worsened_findings": worsened,
        "improved_findings": improved,
        "state_transitions": state_transitions,
        "reactivated_accepted_risks": reactivated_accepted_risks,
        "accepted_risk_summary": accepted_summary,
        "stale_accepted_risks": [dict(row) for row in accepted_summary.get("stale") or [] if isinstance(row, dict)],
        "worsened_count": len(worsened),
        "improved_count": len(improved),
        "state_transition_count": len(state_transitions),
        "reactivated_accepted_risk_count": len(reactivated_accepted_risks),
        "stale_accepted_risk_count": stale_count,
    }


def _posture_drift_summary(left: Path, right: Path) -> dict[str, Any]:
    before = _finding_index(_load_findings(left))
    after = _finding_index(_load_findings(right))
    new_keys = sorted(set(after) - set(before))
    resolved_keys = sorted(set(before) - set(after))
    # R054: a finding is resolved only when the later run's collector for it completed. When the later run records
    # its collector coverage and the finding's collector did not complete there (or did not run), the finding was not
    # reassessed. ``auditex compare`` refines this with the rule inputs and the bundle and tenant checks.
    # A later run that recorded no coverage at all completed no collector, so a removed finding that names one was
    # not reassessed either; a finding that names no collector gives no evidence either way and stays resolved.
    later_coverage = _collector_coverage(right)
    not_reassessed_keys: list[str] = []
    still_resolved: list[str] = []
    for key in resolved_keys:
        collector = str(before[key].get("collector") or "")
        (not_reassessed_keys if collector and not later_coverage.get(collector, False) else still_resolved).append(key)
    resolved_keys = still_resolved
    shared = shared_finding_drift(before, after)
    return {
        "new_findings": new_keys,
        "resolved_findings": resolved_keys,
        "not_reassessed_findings": not_reassessed_keys,
        **shared,
        "new_count": len(new_keys),
        "resolved_count": len(resolved_keys),
        "not_reassessed_count": len(not_reassessed_keys),
        "notification_recommended": bool(
            new_keys
            or shared["worsened_findings"]
            or shared["reactivated_accepted_risks"]
            or shared["stale_accepted_risk_count"] > 0
        ),
    }


def _filter_changed_rows(
    kind: str,
    shared_keys: list[RowKey],
    before_index: dict[RowKey, dict[str, Any]],
    after_index: dict[RowKey, dict[str, Any]],
    *,
    classic: bool,
    names: dict[RowKey, str],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    changed: list[dict[str, Any]] = []
    suppressed: list[dict[str, Any]] = []
    for key in shared_keys:
        before = before_index[key]
        after = after_index[key]
        if before == after:
            continue
        changed_paths = _collect_changed_paths(before, after)
        if not classic and changed_paths and all(_is_volatile_path(path, kind=kind) for path in changed_paths):
            suppressed.append(
                {
                    "key": names[key],
                    "before": before,
                    "after": after,
                    "reason": "volatile_fields_only",
                    "changed_paths": changed_paths,
                    "kind": kind,
                }
            )
            continue
        changed.append({"key": names[key], "before": before, "after": after})
    return changed, suppressed


def _load_records(run_dir: Path, path: Path) -> tuple[str, list[dict[str, Any]]]:
    relative = path.relative_to(run_dir)
    data = read_run_file(run_dir, relative)
    try:
        payload = json.loads(data.decode("utf-8"))
    except (ValueError, RecursionError):
        raise MalformedRunEvidence(run_dir, relative.as_posix()) from None
    if not isinstance(payload, dict):
        raise MalformedRunEvidence(run_dir, relative.as_posix())
    kind = str(payload.get("kind") or path.stem)
    records = payload.get("records", [])
    if not isinstance(records, list) or any(not isinstance(item, dict) for item in records):
        # Unreadable rows must not be counted as removed.
        raise MalformedRunEvidence(run_dir, relative.as_posix())
    return kind, records


# A row's comparison key: whether it is positional (the row carries no identity field), then its readable text. Keeping
# the two kinds apart stops an anonymous row at position 0 pairing with a row whose id is 0: both read ``kind:0``.
RowKey = tuple[bool, str]


def _record_key(record: dict[str, Any], kind: str, index: int) -> RowKey:
    """The row's identity, in the order the evidence index and the validator use (R053)."""
    for field in ("key", "id", "display_name", "name", "collector", "surface"):
        value = record.get(field)
        if value is not None and str(value).strip():
            return (False, str(value) if field == "key" else f"{kind}:{value}")
    return (True, f"{kind}:{index}")


def _rows_match(before: dict[str, Any], after: dict[str, Any], kind: str, *, classic: bool) -> bool:
    """Whether two rows differ in volatile fields at most (or not at all, for a classic diff)."""
    if before == after:
        return True
    if classic:
        return False
    paths = _collect_changed_paths(before, after)
    return bool(paths) and all(_is_volatile_path(path, kind=kind) for path in paths)


def _pair_duplicates(
    before: list[dict[str, Any]], after: list[dict[str, Any]], kind: str, *, classic: bool
) -> tuple[list[tuple[int, int]], list[int], list[int]]:
    """Pair the rows of one repeated key: equal rows first, then rows differing only in volatile fields, then the
    rest in order. Returns the (before, after) position pairs and the unpaired positions on each side."""
    free_after = list(range(len(after)))
    pairs: list[tuple[int, int]] = []
    unpaired_before: list[int] = []
    for exact in (True, False):
        waiting: list[int] = []
        for left in (unpaired_before if not exact else range(len(before))):
            match = next(
                (
                    right
                    for right in free_after
                    if (before[left] == after[right] if exact else _rows_match(before[left], after[right], kind, classic=classic))
                ),
                None,
            )
            if match is None:
                waiting.append(left)
            else:
                free_after.remove(match)
                pairs.append((left, match))
        unpaired_before = waiting
    leftover = min(len(unpaired_before), len(free_after))
    pairs.extend(zip(unpaired_before[:leftover], free_after[:leftover], strict=True))
    pairs.sort()
    return pairs, unpaired_before[leftover:], free_after[leftover:]


def _row_key_names(keys: set[RowKey]) -> tuple[dict[RowKey, str], list[str]]:
    """The readable key each row is reported under, unique within the kind, and the texts two kinds of key shared.

    An identity key keeps its text. A positional key whose text an identity key also reads (an anonymous row at
    position 0 and a row whose id is 0 both read ``kind:0``) is reported as ``kind:0#2`` (the next free suffix), so
    a consumer indexing the changed rows by key keeps both.
    """
    texts = {key[1] for key in keys}
    identity_texts = {text for positional, text in keys if not positional}
    names: dict[RowKey, str] = {}
    shared: list[str] = []
    for key in sorted(keys):
        positional, text = key
        if not positional or text not in identity_texts:
            names[key] = text
            continue
        shared.append(text)
        suffix = 2
        while f"{text}#{suffix}" in texts:
            suffix += 1
        names[key] = f"{text}#{suffix}"
        texts.add(names[key])
    return names, shared


def _suffixed_keys(key: RowKey, count: int, taken: set[RowKey]) -> list[RowKey]:
    """``key`` then ``key#2``, ``key#3``... (``count`` keys), skipping a suffix that is already taken."""
    keys = [key]
    suffix = 2
    while len(keys) < count:
        generated = (key[0], f"{key[1]}#{suffix}")
        suffix += 1
        if generated not in taken:
            taken.add(generated)
            keys.append(generated)
    return keys[:count]


def _paired_record_indexes(
    before_rows: list[dict[str, Any]], after_rows: list[dict[str, Any]], kind: str, *, classic: bool
) -> tuple[dict[RowKey, dict[str, Any]], dict[RowKey, dict[str, Any]], list[str]]:
    """Both runs' rows by key, and the keys more than one row of a run carries.

    A repeated key is reported, not overwritten. Its rows are paired across the runs (equal rows first, so a reordered
    but unchanged set reads unchanged) and every pair after the first, and every unpaired row, gets a ``#2``, ``#3``
    suffix so every row is compared. A suffix that is also a real key in either run is skipped, so a generated key
    never replaces or pairs with a real one.
    """
    before_keys = [_record_key(record, kind, position) for position, record in enumerate(before_rows)]
    after_keys = [_record_key(record, kind, position) for position, record in enumerate(after_rows)]
    taken = set(before_keys) | set(after_keys)
    before_groups: dict[RowKey, list[int]] = {}
    after_groups: dict[RowKey, list[int]] = {}
    for groups, keys in ((before_groups, before_keys), (after_groups, after_keys)):
        for position, key in enumerate(keys):
            groups.setdefault(key, []).append(position)
    before_index: dict[RowKey, dict[str, Any]] = {}
    after_index: dict[RowKey, dict[str, Any]] = {}
    duplicates: list[str] = []
    for key in dict.fromkeys([*before_keys, *after_keys]):
        lefts, rights = before_groups.get(key, []), after_groups.get(key, [])
        if len(lefts) <= 1 and len(rights) <= 1:
            if lefts:
                before_index[key] = before_rows[lefts[0]]
            if rights:
                after_index[key] = after_rows[rights[0]]
            continue
        duplicates.append(key[1])
        pairs, only_before, only_after = _pair_duplicates(
            [before_rows[position] for position in lefts], [after_rows[position] for position in rights], kind, classic=classic
        )
        row_keys = iter(_suffixed_keys(key, len(pairs) + len(only_before) + len(only_after), taken))
        for left, right in pairs:
            row_key = next(row_keys)
            before_index[row_key] = before_rows[lefts[left]]
            after_index[row_key] = after_rows[rights[right]]
        for left in only_before:
            before_index[next(row_keys)] = before_rows[lefts[left]]
        for right in only_after:
            after_index[next(row_keys)] = after_rows[rights[right]]
    return before_index, after_index, duplicates


def admit_run_files(run_dir: str | Path) -> None:
    """Open every file ``diff_run_directories`` reads through its guarded loaders, without comparing anything.

    An unsafe file (a link, a private key, an oversize artifact) raises ``UnsafeRunFileError`` here, before a compare
    gate could block the pair unread. Malformed content is left to the comparison, which blocks the pair.
    """
    run = Path(run_dir)
    for relative in (
        "run-manifest.json",
        "normalized/snapshot.json",
        "normalized/coverage_ledger.json",
        "summary.json",
        "reports/report-pack.json",
    ):
        _load_json(run, relative)
    normalized = run / "normalized"
    if normalized.exists():
        for path in sorted(normalized.glob("*.json")):
            hash_run_file(run, path.relative_to(run))


def _records_for_run(run_dir: Path) -> tuple[dict[str, str], dict[str, list[dict[str, Any]]]]:
    normalized_dir = run_dir / "normalized"
    if not normalized_dir.exists():
        return {}, {}

    files: dict[str, str] = {}
    records_by_kind: dict[str, list[dict[str, Any]]] = {}
    for path in sorted(normalized_dir.glob("*.json")):
        kind, records = _load_records(run_dir, path)
        if not records:
            continue
        files[kind] = path.name
        records_by_kind[kind] = records
    return files, records_by_kind


# Sections whose rows name no read of their own -> the reads they are built from (``<collector>.<section>``).
_DERIVED_KIND_SOURCES: dict[str, tuple[str, ...]] = {
    "effective_admin_set": ("identity.roleAssignments", "identity.users"),
    "identity_control_verdicts": ("conditional_access.conditionalAccessPolicies",),
    "privileged_roles": ("identity.roleAssignments",),
    "relationships": ("conditional_access.conditionalAccessPolicies",),
}


class _RowReads:
    """Which run read the source of a row, so that a row missing from a run whose read failed is not called removed.

    A row names its read as ``<collector>.<section>``. A read counts as done when its collector completed or, for a
    collector that is only partial, when ``normalization_coverage`` says this section was collected whole. A run that
    recorded no collector at all, and a row that names no collector either run knows, say nothing: such a row is
    compared as it stands.
    """

    def __init__(self, runs: Mapping[str, Path], records: Mapping[str, Mapping[str, list[dict[str, Any]]]]) -> None:
        self._statuses = {side: _collector_statuses(run_dir) for side, run_dir in runs.items()}
        self._sections: dict[str, dict[str, dict[str, Any]]] = {}
        self._kind_sources: dict[str, set[str]] = {}
        self._section_names: dict[str, str] = {}
        for side, by_kind in records.items():
            rows = [row for row in by_kind.get("normalization_coverage", []) if row.get("source")]
            self._sections[side] = {str(row["source"]): row for row in rows}
            for row in rows:
                self._section_names.setdefault(str(row.get("source_name")), str(row["source"]))
            for kind, kind_rows in by_kind.items():
                sources = self._kind_sources.setdefault(kind, set())
                sources.update(str(row["source"]) for row in kind_rows if isinstance(row.get("source"), str))

    def _sources(self, kind: str, row: Mapping[str, Any]) -> tuple[str, ...]:
        if kind in _DERIVED_KIND_SOURCES:
            sources = _DERIVED_KIND_SOURCES[kind]
            if kind == "effective_admin_set" and (
                ROUTE_ELIGIBLE in (row.get("routes") or [])
                or any(isinstance(role, dict) and role.get("group_assignment") == "eligible" for role in row.get("roles") or [])
            ):
                return (*sources, "identity_governance.roleEligibilitySchedules")
            return sources
        name = row.get("source") or row.get("source_section")
        if not isinstance(name, str):
            return ()
        if name in _DERIVED_KIND_SOURCES:
            return _DERIVED_KIND_SOURCES[name]
        # A friendly name cites the normalised section it was taken from, and a policy only the section of its read.
        return tuple(sorted(self._kind_sources.get(name) or ())) or (self._section_names.get(name, name),)

    def gap(self, side: str, kind: str, row: Mapping[str, Any]) -> str | None:
        """Why the run on ``side`` could not have shown ``row``, or ``None``."""
        return next((gap for source in self._sources(kind, row) if (gap := self._source_gap(side, source))), None)

    def _source_gap(self, side: str, source: str) -> str | None:
        collector = source.split(".", 1)[0]
        statuses = self._statuses[side]
        section = self._sections[side].get(source)
        if not statuses or not any(collector in known for known in self._statuses.values()):
            return f"section_failed:{source}" if section and section.get("collection_status") == "failed" else None
        if collector not in statuses:
            return f"collector_not_run:{collector}"
        complete, status = statuses[collector]
        if complete:
            return f"section_failed:{source}" if section and section.get("collection_status") == "failed" else None
        if section and section.get("complete") is True and section.get("collection_status") == "collected":
            return None
        return f"collector_{status}:{collector}"


def _run_metadata(run_dir: Path) -> dict[str, Any]:
    manifest = _load_json(run_dir, "run-manifest.json")
    snapshot = _load_json(run_dir, "normalized/snapshot.json")
    snapshot_meta = snapshot if isinstance(snapshot, dict) else {}
    platform = manifest.get("platform") or snapshot_meta.get("platform") or "m365"
    return {
        "path": str(run_dir),
        "platform": platform,
        "tenant_name": manifest.get("tenant_name") or snapshot_meta.get("tenant_name"),
        "tenant_id": manifest.get("tenant_id") or snapshot_meta.get("tenant_id"),
        "run_id": manifest.get("run_id") or snapshot_meta.get("run_id"),
        "created_utc": manifest.get("created_utc"),
        "overall_status": manifest.get("overall_status"),
        "auditor_profile": manifest.get("auditor_profile"),
    }


def _diff_citations(
    *,
    left: Path,
    right: Path,
    compared_files: list[str],
) -> tuple[list[dict[str, Any]], list[str]]:
    rows: list[dict[str, Any]] = []
    missing: list[str] = []

    left_manifest = left / "run-manifest.json"
    right_manifest = right / "run-manifest.json"
    if left_manifest.exists() or right_manifest.exists():
        rows.append({"artifact_path": "run-manifest.json", "reason": "Run identity and compare gate for both compared runs."})
    else:
        missing.append("run-manifest.json")

    if compared_files:
        rows.extend(
            {"artifact_path": f"normalized/{path}", "reason": "Normalized records compared across both runs."}
            for path in compared_files
        )
    else:
        missing.append("normalized/*.json")

    return dedupe_citations(rows), sorted(set(missing))


def _tenant_key(info: dict[str, Any]) -> str | None:
    value = info.get("tenant_id")
    if not value or value == "my_customer":
        return None
    return canonical_tenant_uuid(value) or str(value).strip().lower() or None


def _same_tenant(left_info: dict[str, Any], right_info: dict[str, Any]) -> bool:
    """Whether two runs read the same tenant.

    Known tenant IDs decide: two different IDs are two tenants whatever their operator-chosen names say. A shared
    tenant name counts only when at most one side records an ID.
    """
    left_id, right_id = _tenant_key(left_info), _tenant_key(right_info)
    if left_id and right_id:
        return left_id == right_id
    return bool(left_info.get("tenant_name")) and left_info.get("tenant_name") == right_info.get("tenant_name")


def diff_run_directories(
    run_a: str | Path, run_b: str | Path, *, classic: bool = False, finding_drift: bool = True,
) -> dict[str, Any]:
    """Compare the normalized records of two runs, and their findings unless ``finding_drift`` is false.

    ``auditex compare`` turns it off, because it judges the findings itself with more checks.
    """
    left = Path(run_a)
    right = Path(run_b)
    left_files, left_records = _records_for_run(left)
    right_files, right_records = _records_for_run(right)
    left_info = _run_metadata(left)
    right_info = _run_metadata(right)
    same_tenant = _same_tenant(left_info, right_info)
    same_platform = str(left_info.get("platform") or "m365") == str(right_info.get("platform") or "m365")

    if not same_platform:
        citations, evidence_missing = _diff_citations(left=left, right=right, compared_files=[])
        return {
            "run_a": str(left),
            "run_b": str(right),
            "run_a_info": left_info,
            "run_b_info": right_info,
            "status": "blocked",
            "reason": "same_platform_required",
            "compare_context": {
                "same_tenant": same_tenant,
                "same_platform": False,
                "gate": "same_platform_required",
            },
            "compared_files": [],
            "summary": {"added": 0, "removed": 0, "changed": 0, "object_kinds": 0},
            "changes": {},
            "citations": citations,
            "citation_summary": build_citation_summary(citations),
            "evidence_missing": evidence_missing,
        }

    compared_files = sorted(set(left_files.values()) | set(right_files.values()))
    changes: dict[str, dict[str, list[dict[str, Any]]]] = {}
    total_added = 0
    total_removed = 0
    total_changed = 0
    raw_total_changed = 0
    suppressed_total_changed = 0
    suppressed_changes: dict[str, list[dict[str, Any]]] = {}
    suppressed_reason_counts: Counter[str] = Counter()
    suppressed_path_counts: Counter[str] = Counter()
    reads = _RowReads({"baseline": left, "current": right}, {"baseline": left_records, "current": right_records})
    not_compared: Counter[tuple[str, str, str, str]] = Counter()

    def shown(kind: str, direction: str, side: str, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """The rows that are really added or removed. ``side`` is the run without them; when it did not read their
        source, their absence says nothing, so they are counted under ``not_compared`` instead."""
        kept = []
        for row in rows:
            gap = reads.gap(side, kind, row)
            if gap is None:
                kept.append(row)
            else:
                not_compared[(kind, direction, side, gap)] += 1
        return kept

    for kind in sorted(set(left_records) | set(right_records)):
        before_rows, after_rows = left_records.get(kind, []), right_records.get(kind, [])
        before_index, after_index, duplicate_keys = _paired_record_indexes(before_rows, after_rows, kind, classic=classic)
        added_keys = sorted(set(after_index) - set(before_index))
        removed_keys = sorted(set(before_index) - set(after_index))
        shared_keys = sorted(set(before_index) & set(after_index))
        names, shared_texts = _row_key_names(set(before_index) | set(after_index))
        duplicate_keys = [*duplicate_keys, *(text for text in shared_texts if text not in duplicate_keys)]
        changed, suppressed = _filter_changed_rows(
            kind, shared_keys, before_index, after_index, classic=classic, names=names
        )
        added_rows = shown(kind, "added", "baseline", [after_index[key] for key in added_keys])
        removed_rows = shown(kind, "removed", "current", [before_index[key] for key in removed_keys])
        changes[kind] = {
            "added": added_rows,
            "removed": removed_rows,
            "changed": changed,
        }
        if duplicate_keys:
            changes[kind]["duplicate_keys"] = sorted(duplicate_keys)
        if suppressed:
            changes[kind]["suppressed"] = suppressed
            suppressed_changes[kind] = suppressed
            for row in suppressed:
                reason = str(row.get("reason") or "suppressed")
                suppressed_reason_counts[reason] += 1
                for path in row.get("changed_paths") or []:
                    if isinstance(path, str) and path:
                        suppressed_path_counts[path] += 1
        total_added += len(added_rows)
        total_removed += len(removed_rows)
        total_changed += len(changed)
        raw_total_changed += len(changed) + len(suppressed)
        suppressed_total_changed += len(suppressed)

    citations, evidence_missing = _diff_citations(left=left, right=right, compared_files=compared_files)
    return {
        "run_a": str(left),
        "run_b": str(right),
        "run_a_info": left_info,
        "run_b_info": right_info,
        "compare_context": {
            "same_tenant": same_tenant,
            "same_platform": same_platform,
        },
        "classic": classic,
        "compared_files": compared_files,
        "summary": {
            "added": total_added,
            "removed": total_removed,
            "changed": total_changed,
            "object_kinds": len(changes),
        },
        # Rows only one run holds because the other did not read their source: neither added nor removed.
        "not_compared": [
            {"kind": kind, "direction": direction, "count": count, "run_without_evidence": side, "reason": gap}
            for (kind, direction, side, gap), count in sorted(not_compared.items())
        ],
        "noise_suppression": {
            "enabled": not classic,
            "profile": "volatile_fields_v1",
            "raw_changed": raw_total_changed,
            "suppressed_changed": suppressed_total_changed,
            "remaining_changed": total_changed,
            "suppressed_object_kinds": len(suppressed_changes),
            "suppressed_reason_counts": dict(sorted(suppressed_reason_counts.items())),
            "suppressed_path_counts": dict(sorted(suppressed_path_counts.items())),
        },
        "drift_summary": _posture_drift_summary(left, right) if finding_drift else {},
        "changes": changes,
        "citations": citations,
        "citation_summary": build_citation_summary(citations),
        "evidence_missing": evidence_missing,
    }
