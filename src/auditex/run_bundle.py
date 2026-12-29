from __future__ import annotations

import json
import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from azure_tenant_audit.guarded_io import guarded_operation
from azure_tenant_audit.resources import path_exists
from azure_tenant_audit.run_files import (
    UnsafeRunFileError,
    open_run_file,
    read_run_file,
)
from azure_tenant_audit.tenant_identity import (
    IDENTITY_FIELDS,
    reconcile_tenant_identity,
)


def _read_json(run_dir: Path, path: Path, fallback: Any, *, field: str = "run-file") -> Any:
    try:
        data = read_run_file(run_dir, _relative_to_run(run_dir, path), field=field)
    except UnsafeRunFileError:
        raise
    except (FileNotFoundError, OSError):
        return fallback
    invalid_text = False
    try:
        text = data.decode("utf-8")
    except UnicodeError:
        invalid_text = True
    if invalid_text:
        raise UnsafeRunFileError(field) from None
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return fallback


def _read_text(run_dir: Path, path: Path, *, field: str = "run-file") -> str | None:
    try:
        data = read_run_file(run_dir, _relative_to_run(run_dir, path), field=field)
    except UnsafeRunFileError:
        raise
    except (FileNotFoundError, OSError):
        return None
    invalid_text = False
    try:
        text = data.decode("utf-8")
    except UnicodeError:
        invalid_text = True
    if invalid_text:
        raise UnsafeRunFileError(field) from None
    return text


def _relative_to_run(run_dir: Path, path: Path) -> Path:
    try:
        relative = path.relative_to(run_dir)
    except ValueError:
        relative = None
    if relative is None:
        raise UnsafeRunFileError("run-file", reason="outside") from None
    return relative


def _file_state(path: Path) -> tuple[int, int, int, int, int] | None:
    """What changes when a file is replaced or written; ``None`` when nothing can be read there."""
    try:
        info = os.lstat(path)
    except (OSError, ValueError):
        return None
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _present(path: Path) -> bool:
    """Whether ``path`` (or a symlink there) exists; a name the file system refuses to look up (over NAME_MAX) is
    absent, never ``OSError`` as CPython 3.11 to 3.13 raise from ``exists`` and ``is_symlink`` (M18-T03d)."""
    if path_exists(path):
        return True
    try:
        return path.is_symlink()
    except (OSError, ValueError):
        return False


def _item_count(value: Any) -> int:
    """A summary.json collector item count; one that is not a finite number reads as 0, like a missing one."""
    try:
        return int(value or 0)
    except (TypeError, ValueError, OverflowError):
        return 0


def _mapping(value: Any) -> dict[str, Any]:
    return dict(value) if isinstance(value, Mapping) else {}


def _valid_object_rows(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(item, Mapping) for item in value)


def _dict_rows(value: Any) -> list[dict[str, Any]]:
    if isinstance(value, list):
        return [dict(item) for item in value if isinstance(item, Mapping)]
    if isinstance(value, Mapping):
        rows = value.get("findings") or value.get("blockers") or value.get("items") or value.get("actions")
        if isinstance(rows, list):
            return [dict(item) for item in rows if isinstance(item, Mapping)]
    return []


def _coverage_gaps(*values: Any) -> list[dict[str, Any]]:
    for value in values:
        gaps = _dict_rows(value)
        if gaps:
            return gaps
    return []


def _scorecard(*values: Any) -> dict[str, Any]:
    for value in values:
        if isinstance(value, Mapping):
            return dict(value)
    return {}


def _action_rows(value: Any) -> list[dict[str, Any]]:
    rows = _dict_rows(value)
    if rows:
        return rows
    if not isinstance(value, Mapping):
        return []

    combined: list[dict[str, Any]] = []
    for key in ("open_findings", "actions", "recommended_actions", "blocked", "waived_findings"):
        section = value.get(key)
        if isinstance(section, list):
            combined.extend(dict(item) for item in section if isinstance(item, Mapping))
    return combined


def _path_text(path: Path) -> str:
    return str(path)


def summarize_recomputed_validation(recomputed: Mapping[str, Any], recorded: Mapping[str, Any]) -> dict[str, Any]:
    """The recomputed validation as the handoff carries it, with legacy citations told apart.

    A ``legacy_unresolved_ref`` is a citation written by a version older than the contract that
    required references to resolve; it fails validation but is not evidence the bundle was edited.
    """
    errors = [
        issue
        for issue in recomputed.get("issues") or []
        if isinstance(issue, Mapping) and issue.get("severity") == "error"
    ]
    legacy = [issue for issue in errors if issue.get("code") == "legacy_unresolved_ref"]
    only_legacy = bool(errors) and len(legacy) == len(errors)
    if recomputed.get("valid") is not False:
        text = "The bundle validates as it stands."
    elif only_legacy:
        text = (
            f"{len(legacy)} evidence reference(s) do not resolve; they were written by a version older than the "
            "contract that requires references to resolve, so this is a legacy bundle, not a sign of editing."
        )
    else:
        text = f"The bundle does not validate as it stands ({len(errors)} error(s))."
    return {
        "valid": recomputed.get("valid"),
        "issue_count": recomputed.get("issue_count"),
        "error_count": recomputed.get("error_count"),
        "warning_count": recomputed.get("warning_count"),
        # False when validation.json records a different verdict than the bundle gives now.
        "matches_validation_json": (recomputed.get("valid") == recorded.get("valid")) if recomputed and recorded else None,
        "legacy_unresolved_ref_count": len(legacy),
        "only_legacy_unresolved_refs": only_legacy,
        "issue_codes": sorted({str(issue.get("code")) for issue in errors})[:20],
        "summary": text,
    }


_NOT_JSON = object()


def no_blockers_recorded(manifest: Mapping[str, Any]) -> bool:
    """Whether a manifest says that nothing blocked the run. Such a run writes no ``blockers/blockers.json``, so the
    absent file is an answer and not missing evidence. The count covers the last session only, so a partial run, one
    resumed for the other collectors for example, cannot say so, and neither can a run without a count."""
    count = _mapping(manifest.get("autopilot_quality")).get("blocker_count")
    return manifest.get("overall_status") == "ok" and count == 0 and not isinstance(count, bool)


class RunBundle:
    """One run folder, read for one operation.

    The manifest, the summary, the report pack and the findings are asked for many times, so each is parsed once and
    again only when its file changes. Accessors return a new outer list or object; what it holds is shared, so a caller
    copies a row before it changes one.
    """

    def __init__(self, run_dir: str | Path) -> None:
        self.run_dir = Path(run_dir)
        self._parsed: dict[Path, tuple[tuple[int, int, int, int, int], Any]] = {}
        self._integrity: dict[str, Any] | None = None
        self._recomputed_validation: dict[str, Any] | None = None

    def path(self, relative: str) -> Path:
        return self.run_dir / relative

    def _kept_json(self, path: Path, fallback: Any, *, field: str) -> Any:
        """``_read_json`` of a file that is asked for repeatedly, parsed again only when the file has changed."""
        state = _file_state(path)
        held = self._parsed.get(path)
        if held is not None and held[0] == state:
            payload = held[1]
        else:
            payload = _read_json(self.run_dir, path, _NOT_JSON, field=field)
            if state is not None and _file_state(path) == state:
                self._parsed[path] = (state, payload)
        if payload is _NOT_JSON:
            return fallback
        return payload.copy() if isinstance(payload, (dict, list)) else payload

    def _candidate_path(self, key: str, fallback: str) -> Path:
        manifest = self.manifest()
        relative = manifest.get(key)
        if relative is not None and not isinstance(relative, str):
            raise UnsafeRunFileError(key)
        selected = Path(str(relative)) if relative else Path(fallback)
        if selected.is_absolute() or selected.drive or ".." in selected.parts or (os.sep != "\\" and "\\" in str(selected)):
            raise UnsafeRunFileError("Run file path must stay inside the run directory")
        parent = self.run_dir
        for part in selected.parts[:-1]:
            parent = parent / part
            if parent.is_symlink():
                raise UnsafeRunFileError("Run file path must contain only directories, without symlinks")
        return self.path(str(selected))

    def _artifact_path(self, key: str, fallback: str) -> Path:
        candidate = self._candidate_path(key, fallback)
        if self.manifest().get(key) and not _present(candidate):
            raise UnsafeRunFileError(key)
        default = self.path(fallback)
        if _present(candidate) or not _present(default):
            return candidate
        return default

    def _artifact_json(self, key: str, fallback: str, default: Any) -> tuple[Path | None, Any]:
        path = self._artifact_path(key, fallback)
        if not _present(path):
            return None, None
        if key in ("report_pack_path", "findings_path"):
            return path, self._kept_json(path, default, field=key)
        return path, _read_json(self.run_dir, path, default, field=key)

    @guarded_operation
    def manifest(self) -> dict[str, Any]:
        manifest = _mapping(self._kept_json(self.path("run-manifest.json"), {}, field="manifest"))
        for field, value in manifest.items():
            if not field.endswith("_path") or not isinstance(value, str) or not value:
                continue
            path = Path(value)
            if path.is_absolute():
                try:
                    path = path.relative_to(self.run_dir.absolute())
                except ValueError:
                    continue
            if path.parts and path.parts[0].casefold() == "operator-inputs":
                raise UnsafeRunFileError(field)
        return manifest

    def summary(self) -> dict[str, Any]:
        path = self._artifact_path("summary_path", "summary.json")
        return _mapping(self._kept_json(path, {}, field="summary_path"))

    def summary_md(self) -> str | None:
        return _read_text(self.run_dir, self._artifact_path("summary_md_path", "summary.md"), field="summary_md_path")

    def diagnostics(self) -> Any:
        return _read_json(self.run_dir, self.path("diagnostics.json"), None)

    def capability_matrix(self) -> tuple[Path | None, Any]:
        root_path = self.path("capability-matrix.json")
        normalized_path = self.path("normalized/capability_matrix.json")
        if _present(root_path):
            return root_path, _read_json(self.run_dir, root_path, [])
        if _present(normalized_path):
            return normalized_path, _read_json(self.run_dir, normalized_path, {})
        return None, None

    def toolchain_readiness(self) -> tuple[Path | None, Any]:
        path = self.path("toolchain-readiness.json")
        return (path, _read_json(self.run_dir, path, {})) if _present(path) else (None, None)

    def live_readiness(self) -> tuple[Path | None, Any]:
        return self._artifact_json("live_readiness_path", "live-readiness.json", {})

    def audit_plan(self) -> tuple[Path | None, Any]:
        return self._artifact_json("audit_plan_path", "audit-plan.json", {})

    def api_inventory(self) -> tuple[Path | None, Any]:
        return self._artifact_json("api_inventory_path", "api-inventory.json", {})

    def data_handling(self) -> tuple[Path | None, Any]:
        return self._artifact_json("data_handling_path", "data-handling.json", {})

    def auth_context(self) -> tuple[Path | None, Any]:
        path = self._artifact_path("auth_context_path", "auth-context.json")
        normalized_path = self.path("normalized/auth_context.json")
        if _present(path):
            return path, _read_json(self.run_dir, path, {}, field="auth_context_path")
        if _present(normalized_path):
            return normalized_path, _read_json(self.run_dir, normalized_path, {})
        return None, None

    def coverage_ledger(self) -> tuple[Path | None, Any]:
        path = self.path("normalized/coverage_ledger.json")
        return (path, _read_json(self.run_dir, path, {})) if _present(path) else (None, None)

    def collector_coverage(self) -> dict[str, dict[str, Any]]:
        """Per-collector completion: ``{collector: {"complete": bool, "status": str}}``.

        Reads the coverage ledger; a bundle without one falls back to the collector
        statuses in ``summary.json``. ``complete`` means the collector finished
        with full coverage, so its findings (or their absence) can be trusted.
        """
        _, ledger = self.coverage_ledger()
        records = ledger.get("records") if isinstance(ledger, Mapping) else None
        coverage: dict[str, dict[str, Any]] = {}
        for row in records if isinstance(records, list) else []:
            if isinstance(row, Mapping) and row.get("collector"):
                status = str(row.get("coverage_status") or "unknown")
                coverage[str(row["collector"])] = {"complete": status.startswith("complete"), "status": status}
        if coverage:
            return coverage
        for row in self._summary_section_stats(self.summary()):
            if row["name"]:
                status = str(row.get("status") or "unknown")
                coverage[row["name"]] = {"complete": status == "ok", "status": status}
        return coverage

    def ai_context(self) -> tuple[Path | None, Any]:
        path = self.path("ai_context.json")
        return (path, _read_json(self.run_dir, path, {})) if _present(path) else (None, None)

    def validation(self) -> tuple[Path | None, Any]:
        return self._artifact_json("validation_path", "validation.json", {})

    def blockers(self) -> tuple[Path | None, Any]:
        return self._artifact_json("blockers_path", "blockers/blockers.json", [])

    def preflight_plan(self) -> tuple[Path | None, Any]:
        return self._artifact_json("preflight_path", "preflight-plan.json", {})

    def has_no_blockers(self) -> bool:
        """Whether the run recorded that nothing blocked it (``no_blockers_recorded``) and holds no blockers file."""
        path, _ = self.blockers()
        return path is None and not self.unreadable(path, list, dict) and no_blockers_recorded(self.manifest())

    def findings(self) -> tuple[Path | None, Any]:
        return self._artifact_json("findings_path", "findings/findings.json", [])

    def report_pack(self) -> tuple[Path | None, Any]:
        return self._artifact_json("report_pack_path", "reports/report-pack.json", {})

    def action_plan(self) -> tuple[Path | None, Any]:
        return self._artifact_json("action_plan_path", "reports/action-plan.json", [])

    def integrity(self) -> dict[str, Any]:
        """Recompute the artifact hashes and compare them with ``bundle-hashes.json``."""
        from azure_tenant_audit.bundle_integrity import verify_bundle_hashes

        if self._integrity is None:
            self._integrity = verify_bundle_hashes(self.run_dir)
        return self._integrity

    def recomputed_validation(self) -> dict[str, Any]:
        """Validate the bundle as it stands now, whatever ``validation.json`` recorded at finalization."""
        from azure_tenant_audit.contracts import build_validation_report

        if self._recomputed_validation is None:
            self._recomputed_validation = build_validation_report(run_dir=self.run_dir, read_only=True)
        return self._recomputed_validation

    def evidence_db_path(self) -> Path | None:
        path = self._artifact_path("evidence_db_path", "index/evidence.sqlite")
        if not _present(path):
            return None
        try:
            with open_run_file(self.run_dir, _relative_to_run(self.run_dir, path)):
                pass
        except FileNotFoundError:
            return None
        return path

    def report_summary(self) -> dict[str, Any]:
        _, report_pack = self.report_pack()
        pack_summary = _mapping(_mapping(report_pack).get("summary"))
        fallback = self.summary()
        return {**fallback, **pack_summary} if pack_summary else fallback

    def finding_rows(self) -> list[dict[str, Any]]:
        return self.finding_rows_with_source()[0]

    def finding_rows_with_source(self) -> tuple[list[dict[str, Any]], Path | None]:
        pack_path, report_pack = self.report_pack()
        packed = _mapping(report_pack).get("findings")
        rows = _dict_rows(packed)
        if rows:
            return rows, pack_path
        path, payload = self.findings()
        rows = _dict_rows(payload)
        if rows or isinstance(payload, list) or (isinstance(payload, Mapping) and isinstance(payload.get("findings"), list)):
            return rows, path
        return rows, pack_path if isinstance(packed, list) else None

    def unreadable_finding_source(self) -> str | None:
        """The finding artifact ``finding_rows`` would read that is present but not JSON of its shape, else ``None``.

        ``finding_rows`` reads such an artifact as holding no findings, which a comparison would take for findings
        that were resolved; a caller that judges drift checks this first and treats the run's findings as unknown.
        """
        unreadable = object()
        pack_path = self._artifact_path("report_pack_path", "reports/report-pack.json")
        if _present(pack_path):
            pack = self._kept_json(pack_path, unreadable, field="report_pack_path")
            if not isinstance(pack, Mapping) or not _valid_object_rows(pack.get("findings", [])):
                return _relative_to_run(self.run_dir, pack_path).as_posix()
            if pack.get("findings"):
                return None
        findings_path = self._artifact_path("findings_path", "findings/findings.json")
        if _present(findings_path):
            payload = self._kept_json(findings_path, unreadable, field="findings_path")
            findings = payload.get("findings", []) if isinstance(payload, Mapping) else payload
            if not _valid_object_rows(findings):
                return _relative_to_run(self.run_dir, findings_path).as_posix()
            if isinstance(payload, Mapping) and not findings:
                fallback = payload.get("blockers") or payload.get("items") or payload.get("actions") or []
                if not _valid_object_rows(fallback):
                    return _relative_to_run(self.run_dir, findings_path).as_posix()
        return None

    def unreadable(self, path: Path | None, *shapes: type) -> str | None:
        """The run-relative name of an artifact that is present but not JSON of one of ``shapes``, else ``None``.

        The loaders above read such a file as an empty one; a caller that says what a run recorded asks this first.
        """
        if path is None or not _present(path):
            return None
        relative = _relative_to_run(self.run_dir, path).as_posix()
        payload = _read_json(self.run_dir, path, None, field=relative)
        return None if isinstance(payload, shapes) else relative

    def finding_source_state(self) -> str:
        """What the run's finding sources say: ``unreadable``, ``missing``, ``empty`` or ``recorded``.

        ``finding_rows`` reads a missing or unreadable source as no findings; this tells those apart from a register
        that was written and holds none (``empty``) and from one that holds rows (``recorded``). The same sources
        ``finding_rows`` reads count: the report pack's ``findings`` list, then the legacy ``findings/findings.json``.
        """
        if self.unreadable_finding_source() is not None:
            return "unreadable"
        if self.finding_rows():
            return "recorded"
        _, report_pack = self.report_pack()
        if isinstance(_mapping(report_pack).get("findings"), list):
            return "empty"
        _, payload = self.findings()
        if isinstance(payload, list) or (isinstance(payload, Mapping) and isinstance(payload.get("findings"), list)):
            return "empty"
        return "missing"

    def action_plan_rows(self) -> list[dict[str, Any]]:
        return self.action_plan_rows_with_source()[0]

    def action_plan_rows_with_source(self) -> tuple[list[dict[str, Any]], Path | None]:
        pack_path, report_pack = self.report_pack()
        packed = _mapping(report_pack).get("action_plan")
        rows = _action_rows(packed)
        if rows:
            return rows, pack_path
        path, payload = self.action_plan()
        rows = _action_rows(payload)
        if rows or (path is not None and self.unreadable(path, list, dict) is None):
            return rows, path
        return rows, pack_path if isinstance(packed, (list, Mapping)) else None

    def proof_table_rows(self) -> list[dict[str, Any]]:
        _, report_pack = self.report_pack()
        rows = _dict_rows(_mapping(report_pack).get("proof_table"))
        if rows:
            return rows
        try:
            from azure_tenant_audit.autopilot import build_proof_table
        except ImportError:
            return []
        return build_proof_table(self.finding_rows())

    def blocker_rows(self) -> list[dict[str, Any]]:
        _, payload = self.blockers()
        return _dict_rows(payload)

    def metadata(self) -> dict[str, Any]:
        indexed = self._index_metadata()
        manifest = self.manifest()
        summary = self.summary()
        report_summary = self.report_summary()
        platform = manifest.get("platform") or report_summary.get("platform") or summary.get("platform") or "m365"
        _, report_pack = self.report_pack()
        _, ai_context = self.ai_context()
        identity_surfaces = {
            "run-manifest.json": manifest,
            "summary.json": summary,
            "reports/report-pack.json#/summary": _mapping(_mapping(report_pack).get("summary")),
            "ai_context.json#/run": _mapping(_mapping(ai_context).get("run")),
        }
        if any(key in _mapping(report_pack) for key in IDENTITY_FIELDS):
            identity_surfaces["reports/report-pack.json"] = _mapping(report_pack)
        if indexed:
            identity_surfaces["index/evidence.sqlite#run_meta"] = indexed
        identity_fields = reconcile_tenant_identity(self.run_dir, identity_surfaces, platform=str(platform))
        section_stats = indexed.get("section_stats") or self._summary_section_stats(summary)
        item_count = indexed.get("item_count")
        if item_count is None:
            item_count = sum(int(row.get("item_count") or 0) for row in section_stats)

        return {
            "path": str(self.run_dir),
            "run_id": indexed.get("run_id") or manifest.get("run_id") or summary.get("run_id"),
            "platform": platform,
            "tenant_name": manifest.get("tenant_name")
            or indexed.get("tenant_name")
            or report_summary.get("tenant_name")
            or summary.get("tenant_name"),
            **identity_fields,
            "workspace_domain": manifest.get("workspace_domain"),
            "customer_id": manifest.get("customer_id"),
            "created_utc": indexed.get("created_utc") or manifest.get("created_utc") or summary.get("created_utc"),
            "overall_status": indexed.get("overall_status")
            or report_summary.get("overall_status")
            or manifest.get("overall_status")
            or summary.get("overall_status"),
            "auditor_profile": indexed.get("auditor_profile")
            or manifest.get("auditor_profile")
            or summary.get("auditor_profile"),
            "section_stats": section_stats,
            "item_count": item_count or 0,
            "risk": report_summary.get("risk") or summary.get("risk") or {},
            "assurance": manifest.get("assurance") or summary.get("assurance") or {},
            "live_readiness": _mapping(self.live_readiness()[1]),
            "autopilot_quality": manifest.get("autopilot_quality") or summary.get("autopilot_quality") or {},
            "provider_scorecard": _scorecard(
                report_summary.get("provider_scorecard"),
                manifest.get("provider_scorecard"),
                summary.get("provider_scorecard"),
            ),
            "coverage_gaps": _coverage_gaps(
                report_summary.get("coverage_gaps"),
                manifest.get("coverage_gaps"),
                summary.get("coverage_gaps"),
            ),
            "evidence_db_path": str(self.evidence_db_path()) if self.evidence_db_path() is not None else None,
        }

    def _index_metadata(self) -> dict[str, Any]:
        try:
            from azure_tenant_audit.evidence_db import load_run_index_summary
        except ImportError:
            return {}
        return _mapping(load_run_index_summary(self.run_dir))

    def _summary_section_stats(self, summary: Mapping[str, Any]) -> list[dict[str, Any]]:
        collector_rows = summary.get("collectors", [])
        if not isinstance(collector_rows, list):
            return []

        rows: list[dict[str, Any]] = []
        for row in collector_rows:
            if not isinstance(row, Mapping):
                continue
            rows.append(
                {
                    "name": str(row.get("name") or ""),
                    "status": row.get("status"),
                    "item_count": _item_count(row.get("item_count")),
                    "message": row.get("message"),
                }
            )
        return rows

    def read(self) -> dict[str, Any]:
        manifest_path = self.path("run-manifest.json")
        summary_path = self._artifact_path("summary_path", "summary.json")
        summary_md_path = self._artifact_path("summary_md_path", "summary.md")
        diagnostics_path = self.path("diagnostics.json")
        result: dict[str, Any] = {
            "run_dir": _path_text(self.run_dir),
            "manifest_path": _path_text(manifest_path),
            "summary_path": _path_text(summary_path),
            "summary_md_path": _path_text(summary_md_path),
            "diagnostics_path": _path_text(diagnostics_path),
        }

        if _present(manifest_path):
            result["manifest"] = self.manifest()
        if _present(summary_path):
            result["summary"] = self.summary()
        summary_md = self.summary_md()
        if summary_md is not None:
            result["summary_md"] = summary_md
        diagnostics = self.diagnostics()
        if diagnostics is not None:
            result["diagnostics"] = diagnostics

        for key, loader in (
            ("capability_matrix", self.capability_matrix),
            ("toolchain_readiness", self.toolchain_readiness),
            ("live_readiness", self.live_readiness),
            ("audit_plan", self.audit_plan),
            ("api_inventory", self.api_inventory),
            ("data_handling", self.data_handling),
            ("auth_context", self.auth_context),
            ("coverage_ledger", self.coverage_ledger),
            ("ai_context", self.ai_context),
            ("validation", self.validation),
            ("blockers", self.blockers),
            ("findings", self.findings),
            ("report_pack", self.report_pack),
            ("action_plan", self.action_plan),
        ):
            path, payload = loader()
            if path is not None:
                result[f"{key}_path"] = _path_text(path)
                result[key] = payload

        if "validation" in result and isinstance(result["validation"], Mapping):
            result["contract_validation"] = {
                "valid": result["validation"].get("valid"),
                "issue_count": result["validation"].get("issue_count", 0),
                "contract_version": result["validation"].get("contract_version"),
            }

        evidence_db_path = self.evidence_db_path()
        if evidence_db_path is not None:
            result["evidence_db_path"] = _path_text(evidence_db_path)
        gaps = _coverage_gaps(
            self.report_summary().get("coverage_gaps"),
            self.manifest().get("coverage_gaps"),
            self.summary().get("coverage_gaps"),
        )
        if gaps:
            result["coverage_gaps"] = gaps
        scorecard = _scorecard(
            self.report_summary().get("provider_scorecard"),
            self.manifest().get("provider_scorecard"),
            self.summary().get("provider_scorecard"),
        )
        if scorecard:
            result["provider_scorecard"] = scorecard
        result["metadata"] = self.metadata()
        return result
