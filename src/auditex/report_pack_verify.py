"""Check a customer pack without the run it came from."""
from __future__ import annotations

import math
import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from azure_tenant_audit.bundle_integrity import (
    BUNDLE_HASHES_SCHEMA_VERSION,
    normalize_digest,
)
from azure_tenant_audit.citations import build_citation_summary
from azure_tenant_audit.guarded_io import guarded_operation
from azure_tenant_audit.run_files import read_run_file
from azure_tenant_audit.waivers import has_expired_waiver

from .report_pack import _PACK_RELATIVE_PATHS, _REDACTED_DERIVATIVE, _pack_file_path
from .report_text import _dict_rows, _mapping, _read_json, _sha256_file, _text

# What ``pack-manifest.json`` repeats from ``handoff.json`` besides the three blocks with an issue code of their own.
_MANIFEST_HANDOFF_FIELDS = ("tenant", "contract", "safety", "quality", "counts", "selected_collectors", "accepted_risks")


def _bundle_hash_rows(path: Path, *, root: Path | None = None) -> dict[str, str] | None:
    """``path -> sha256`` from a copied ``bundle-hashes.json``, or ``None`` when it is not a hash manifest."""
    payload = _read_json(path, None, root=root)
    rows = payload.get("artifacts") if isinstance(payload, Mapping) else None
    if not isinstance(rows, list):
        return None
    result: dict[str, str] = {}
    for row in rows:
        if not isinstance(row, Mapping) or not isinstance(row.get("path"), str) or not isinstance(row.get("sha256"), str):
            return None
        result[row["path"]] = row["sha256"]
    return result


def _issue_value(value: Any) -> Any:
    """A pack's own value as an issue repeats it: text, a finite number or a list of them, never an object whose keys
    would carry the pack's text past the tenant-data fence."""
    if isinstance(value, (str, int)) or (isinstance(value, float) and math.isfinite(value)):
        return value
    if isinstance(value, list):
        return [_issue_value(item) for item in value]
    return str(value)


def _merge_pack_issues(issues: list[dict[str, Any]], pack_path: Path) -> list[dict[str, Any]]:
    """Report each problem once, with pack-relative paths, listing every check that caught it."""
    pack_root = pack_path.resolve()
    pack_spelled = Path(os.path.abspath(pack_path))
    merged: dict[tuple[Any, ...], dict[str, Any]] = {}
    for issue in issues:
        path = issue.get("path")
        if isinstance(path, str) and path:
            try:
                # As spelled first, so a symbolic link is reported where it sits and not as the file it points to.
                issue = {**issue, "path": Path(os.path.abspath(path)).relative_to(pack_spelled).as_posix()}
            except ValueError:
                try:
                    issue = {**issue, "path": Path(path).resolve().relative_to(pack_root).as_posix()}
                except ValueError:
                    pass
        key = tuple(issue.get(field) for field in ("code", "path", "expected", "actual", "field", "helper"))
        if issue.get("path") is None or key not in merged:
            merged[key if issue.get("path") is not None else (len(merged), id(issue))] = issue
            continue
        existing = merged[key]
        sources = existing.setdefault("sources", [existing["source"]] if existing.get("source") else [])
        if issue.get("source") and issue["source"] not in sources:
            sources.append(issue["source"])
    return list(merged.values())


@guarded_operation
def verify_enterprise_handoff_pack(
    pack_dir: str | Path,
    *,
    expect_manifest_sha256: str | None = None,
    expect_checksums_sha256: str | None = None,
    expect_pack_manifest_sha256: str | None = None,
) -> dict[str, Any]:
    """Check a customer pack against its own manifest, checksums and copied hash manifest.

    ``expect_manifest_sha256`` is the SHA-256 of the run's ``bundle-hashes.json``, ``expect_checksums_sha256`` that of
    the pack's ``checksums.sha256`` and ``expect_pack_manifest_sha256`` that of its ``pack-manifest.json``, each
    received over a separate channel. The pack carries its own copies of all three, so a pack edited and re-hashed by
    someone who can write to it agrees with itself and only these values (see ``digests`` in the result) can say
    otherwise. ``None`` means that no value was received; anything else that is not a SHA-256, an empty text included,
    is a ``ValueError``, never a check that quietly does not run.
    """
    expected_digests: dict[str, str] = {}
    for field, option, supplied in (
        ("bundle_hashes_sha256", "expect_manifest_sha256", expect_manifest_sha256),
        ("checksums_sha256", "expect_checksums_sha256", expect_checksums_sha256),
        ("pack_manifest_sha256", "expect_pack_manifest_sha256", expect_pack_manifest_sha256),
    ):
        if supplied is None:
            continue
        try:
            expected_digests[field] = normalize_digest(supplied)
        except ValueError:
            raise ValueError(f"{option}: expected a 64-character hexadecimal digest") from None
    pack_path = Path(pack_dir)
    manifest_path = pack_path / "pack-manifest.json"
    manifest = _mapping(_read_json(manifest_path, {}, root=pack_path))
    issues: list[dict[str, Any]] = []
    checked_files: set[str] = set()
    listed_paths: set[Path] = {manifest_path.resolve()}

    def add_issue(code: str, message: str, **details: Any) -> None:
        issue = {"code": code, "message": message}
        issue.update({key: _issue_value(value) for key, value in details.items() if value is not None})
        issues.append(issue)

    def check_file(path: Path | None, expected: str | None, *, source: str) -> None:
        if path is None:
            add_issue("missing_path", "Manifest row has no file path.", source=source)
            return
        checked_files.add(str(path))
        if not path.exists() and not path.is_symlink():
            add_issue("missing_file", "Expected pack file is missing.", path=str(path), source=source)
            return
        if not expected:
            add_issue("missing_expected_hash", "Expected SHA-256 is missing.", path=str(path), source=source)
            return
        actual = _sha256_file(path, root=pack_path)
        if actual != expected:
            add_issue(
                "checksum_mismatch",
                "Pack file SHA-256 does not match the manifest.",
                path=str(path),
                expected=expected,
                actual=actual,
                source=source,
            )

    if not manifest_path.exists():
        add_issue("missing_pack_manifest", "pack-manifest.json is missing.", path=str(manifest_path))
    elif not manifest:
        add_issue("invalid_pack_manifest", "pack-manifest.json is not valid JSON.", path=str(manifest_path))
    elif manifest.get("kind") != "auditex_enterprise_handoff_pack":
        add_issue(
            "invalid_pack_kind",
            "pack-manifest.json is not an Auditex enterprise handoff pack.",
            path=str(manifest_path),
            kind=manifest.get("kind"),
        )

    manifest_output_dir = Path(str(manifest.get("output_dir") or pack_path))
    generated = _dict_rows(manifest.get("generated_files"))
    sources = _dict_rows(manifest.get("source_artifacts"))
    source_payload = _mapping(manifest.get("source"))
    manifest_validation_summary = _mapping(source_payload.get("validation_summary"))
    manifest_reviewer_summary = _mapping(source_payload.get("reviewer_summary"))

    for row in generated:
        generated_file = _pack_file_path(pack_path, manifest_output_dir, row.get("path"))
        if generated_file is not None:
            listed_paths.add(generated_file.resolve())
        check_file(
            generated_file,
            _text(row.get("sha256")) or None,
            source=f"manifest.generated:{row.get('name') or row.get('path')}",
        )

    for row in sources:
        if row.get("present") is False:
            continue
        source_file = _pack_file_path(pack_path, manifest_output_dir, row.get("path"))
        if source_file is not None:
            listed_paths.add(source_file.resolve())
        check_file(
            source_file,
            _text(row.get("sha256")) or None,
            source=f"manifest.source:{row.get('source_path') or row.get('path')}",
        )

    generated_by_name = {
        str(row.get("name") or Path(str(row.get("path") or "")).name): row
        for row in generated
        if row.get("name") or row.get("path")
    }
    handoff_row = generated_by_name.get("handoff.json")
    handoff_payload = _mapping(
        _read_json(
            _pack_file_path(pack_path, manifest_output_dir, handoff_row.get("path")) if handoff_row else None,
            {},
            root=pack_path,
        )
    )
    # handoff.json has a line in checksums.sha256 and pack-manifest.json has none, so the handoff's figure counts too:
    # setting the manifest's own count to zero does not hide a lapsed acceptance.
    for name, risks in (("handoff.json", _mapping(handoff_payload.get("accepted_risks"))),
                        ("pack-manifest.json", _mapping(source_payload.get("accepted_risks")))):
        stale_count = risks.get("stale_count") or 0
        if not isinstance(stale_count, int):
            add_issue("invalid_accepted_risks", f"{name} accepted_risks stale_count is not a whole number.",
                      path=str(pack_path / name))
            break
        # ``stale_count`` is from the day the pack was written; a waiver can have expired since.
        lapsed = [row for row in _dict_rows(risks.get("accepted_risks")) if has_expired_waiver({"waiver": row})]
        if stale_count > 0 or lapsed:
            add_issue(
                "stale_accepted_risk",
                "Customer pack includes accepted risks whose expiry date has passed.",
                stale_count=max(stale_count, len(lapsed)),
                findings=list(dict.fromkeys(
                    row["id"] for row in [*_dict_rows(risks.get("stale")), *lapsed] if isinstance(row.get("id"), str) and row["id"])),
            )
            break
    if not manifest_validation_summary:
        add_issue(
            "missing_manifest_validation_summary",
            "pack-manifest.json source is missing validation_summary.",
            path=str(manifest_path),
        )
    elif manifest_validation_summary != _mapping(handoff_payload.get("validation_summary")):
        add_issue(
            "invalid_manifest_validation_summary",
            "pack-manifest.json validation_summary does not match handoff.json.",
            path=str(manifest_path),
        )
    manifest_integrity = _mapping(source_payload.get("integrity"))
    if manifest_integrity and manifest_integrity != _mapping(handoff_payload.get("integrity")):
        add_issue(
            "invalid_manifest_integrity",
            "pack-manifest.json integrity does not match handoff.json.",
            path=str(manifest_path),
        )
    if not manifest_reviewer_summary:
        add_issue(
            "missing_manifest_reviewer_summary",
            "pack-manifest.json source is missing reviewer_summary.",
            path=str(manifest_path),
        )
    elif manifest_reviewer_summary != _mapping(handoff_payload.get("reviewer_summary")):
        add_issue(
            "invalid_manifest_reviewer_summary",
            "pack-manifest.json reviewer_summary does not match handoff.json.",
            path=str(manifest_path),
        )
    # The other figures the manifest repeats. A block that the manifest of an earlier version does not have is skipped.
    if handoff_payload:
        permissions_row = generated_by_name.get("permissions.json")
        permissions_payload = _mapping(_read_json(
            _pack_file_path(pack_path, manifest_output_dir, permissions_row.get("path")) if permissions_row else None,
            {},
            root=pack_path,
        ))
        repeated = [
            ("handoff_status", manifest, handoff_payload, "handoff.json"),
            *((field, source_payload, handoff_payload, "handoff.json") for field in _MANIFEST_HANDOFF_FIELDS),
            *((field, _mapping(source_payload.get("permissions")), permissions_payload, "permissions.json")
              for field in ("counts", "missing_permissions")),
        ]
        for field, copied_from, original, name in repeated:
            if field in copied_from and copied_from[field] != original.get(field):
                add_issue(
                    "manifest_source_mismatch",
                    f"pack-manifest.json {field} does not match {name}.",
                    path=str(manifest_path),
                    field=field,
                    helper=name,
                )

    def verify_generated_helper_citations(helper_name: str) -> None:
        row = generated_by_name.get(helper_name)
        if not row:
            return
        helper_file = _pack_file_path(pack_path, manifest_output_dir, row.get("path"))
        helper_payload = _mapping(_read_json(helper_file, {}, root=pack_path))
        if "citations" not in helper_payload:
            add_issue(
                "missing_generated_helper_citations",
                f"Generated helper {helper_name} is missing citations.",
                path=str(helper_file) if helper_file is not None else None,
                helper=helper_name,
            )
            return
        citations = _dict_rows(helper_payload.get("citations"))
        citation_summary = _mapping(helper_payload.get("citation_summary"))
        if not citation_summary:
            add_issue(
                "missing_generated_helper_citation_summary",
                f"Generated helper {helper_name} is missing citation_summary.",
                path=str(helper_file) if helper_file is not None else None,
                helper=helper_name,
            )
            return
        expected_summary = build_citation_summary(citations)
        for key in ("citation_count", "artifact_count", "record_key_count", "json_pointer_count", "evidence_missing"):
            if citation_summary.get(key) != expected_summary.get(key):
                add_issue(
                    "invalid_generated_helper_citation_summary",
                    f"Generated helper {helper_name} has a citation_summary that does not match citations.",
                    path=str(helper_file) if helper_file is not None else None,
                    helper=helper_name,
                    field=key,
                    expected=expected_summary.get(key),
                    actual=citation_summary.get(key),
                )
                return
        if [str(item) for item in citation_summary.get("artifacts") or []] != [str(item) for item in expected_summary.get("artifacts") or []]:
            add_issue(
                "invalid_generated_helper_citation_summary",
                f"Generated helper {helper_name} has citation_summary artifacts that do not match citations.",
                path=str(helper_file) if helper_file is not None else None,
                helper=helper_name,
            )
            return
        if helper_name != "proof-table.json":
            return
        cited_artifacts = {str(citation.get("artifact_path") or "").strip() for citation in citations if str(citation.get("artifact_path") or "").strip()}
        cited_artifact_keys = {
            (
                str(citation.get("artifact_path") or "").strip(),
                str(citation.get("record_key") or "").strip(),
            )
            for citation in citations
            if str(citation.get("artifact_path") or "").strip()
        }
        cited_artifact_json_pointers = {
            (
                str(citation.get("artifact_path") or "").strip(),
                str(citation.get("json_pointer") or "").strip(),
            )
            for citation in citations
            if str(citation.get("artifact_path") or "").strip()
        }
        for proof_row in _dict_rows(helper_payload.get("proof_table")):
            artifact_path = str(proof_row.get("artifact_path") or "").strip()
            if not artifact_path:
                continue
            if artifact_path not in cited_artifacts:
                add_issue(
                    "missing_generated_helper_proof_citation",
                    "Generated helper proof-table.json references an artifact not covered by citations.",
                    path=str(helper_file) if helper_file is not None else None,
                    helper=helper_name,
                    artifact_path=artifact_path,
                    finding_id=proof_row.get("finding_id") or proof_row.get("id"),
                )
                return
            record_key = str(proof_row.get("record_key") or "").strip()
            if record_key and (artifact_path, record_key) not in cited_artifact_keys:
                add_issue(
                    "missing_generated_helper_proof_record_key_citation",
                    "Generated helper proof-table.json record_key is not covered by citations.",
                    path=str(helper_file) if helper_file is not None else None,
                    helper=helper_name,
                    artifact_path=artifact_path,
                    record_key=record_key,
                    finding_id=proof_row.get("finding_id") or proof_row.get("id"),
                )
                return
            json_pointer = str(proof_row.get("json_pointer") or "").strip()
            if json_pointer and (artifact_path, json_pointer) not in cited_artifact_json_pointers:
                add_issue(
                    "missing_generated_helper_proof_json_pointer_citation",
                    "Generated helper proof-table.json json_pointer is not covered by citations.",
                    path=str(helper_file) if helper_file is not None else None,
                    helper=helper_name,
                    artifact_path=artifact_path,
                    json_pointer=json_pointer,
                    finding_id=proof_row.get("finding_id") or proof_row.get("id"),
                )
                return

    for helper_name in ("handoff.json", "api-calls.json", "permissions.json", "proof-table.json"):
        verify_generated_helper_citations(helper_name)

    report_pack_source = next(
        (
            row
            for row in sources
            if str(row.get("source_path") or row.get("path") or "").endswith("reports/report-pack.json")
        ),
        None,
    )
    if report_pack_source and report_pack_source.get("present") is not False:
        report_pack_file = _pack_file_path(pack_path, manifest_output_dir, report_pack_source.get("path"))
        report_pack_payload = _mapping(_read_json(report_pack_file, {}, root=pack_path))
        citations = _dict_rows(report_pack_payload.get("citations"))
        if not citations:
            add_issue(
                "missing_report_pack_citations",
                "Customer pack source report-pack.json is missing citations.",
                path=str(report_pack_file) if report_pack_file is not None else None,
            )
        citation_summary = _mapping(report_pack_payload.get("citation_summary"))
        if not citation_summary:
            add_issue(
                "missing_report_pack_citation_summary",
                "Customer pack source report-pack.json is missing citation_summary.",
                path=str(report_pack_file) if report_pack_file is not None else None,
            )
        else:
            expected_summary = build_citation_summary(citations)
            for key in ("citation_count", "artifact_count", "record_key_count", "json_pointer_count", "evidence_missing"):
                if citation_summary.get(key) != expected_summary.get(key):
                    add_issue(
                        "invalid_report_pack_citation_summary",
                        "Customer pack source report-pack.json has a citation_summary that does not match citations.",
                        path=str(report_pack_file) if report_pack_file is not None else None,
                        field=key,
                        expected=expected_summary.get(key),
                        actual=citation_summary.get(key),
                    )
                    break
            else:
                if [str(item) for item in citation_summary.get("artifacts") or []] != [str(item) for item in expected_summary.get("artifacts") or []]:
                    add_issue(
                        "invalid_report_pack_citation_summary",
                        "Customer pack source report-pack.json has citation_summary artifacts that do not match citations.",
                        path=str(report_pack_file) if report_pack_file is not None else None,
                    )

        cited_artifacts = {str(row.get("artifact_path") or "").strip() for row in citations if str(row.get("artifact_path") or "").strip()}
        cited_artifact_keys = {
            (
                str(row.get("artifact_path") or "").strip(),
                str(row.get("record_key") or "").strip(),
            )
            for row in citations
            if str(row.get("artifact_path") or "").strip()
        }
        cited_artifact_json_pointers = {
            (
                str(row.get("artifact_path") or "").strip(),
                str(row.get("json_pointer") or "").strip(),
            )
            for row in citations
            if str(row.get("artifact_path") or "").strip()
        }
        for proof_row in _dict_rows(report_pack_payload.get("proof_table")):
            artifact_path = str(proof_row.get("artifact_path") or "").strip()
            if not artifact_path:
                continue
            if artifact_path not in cited_artifacts:
                add_issue(
                    "missing_report_pack_proof_citation",
                    "Customer pack source report-pack.json proof_table references an artifact not covered by citations.",
                    path=str(report_pack_file) if report_pack_file is not None else None,
                    artifact_path=artifact_path,
                    finding_id=proof_row.get("finding_id") or proof_row.get("id"),
                )
                break
            record_key = str(proof_row.get("record_key") or "").strip()
            if record_key and (artifact_path, record_key) not in cited_artifact_keys:
                add_issue(
                    "missing_report_pack_proof_record_key_citation",
                    "Customer pack source report-pack.json proof_table record_key is not covered by citations.",
                    path=str(report_pack_file) if report_pack_file is not None else None,
                    artifact_path=artifact_path,
                    record_key=record_key,
                    finding_id=proof_row.get("finding_id") or proof_row.get("id"),
                )
                break
            json_pointer = str(proof_row.get("json_pointer") or "").strip()
            if json_pointer and (artifact_path, json_pointer) not in cited_artifact_json_pointers:
                add_issue(
                    "missing_report_pack_proof_json_pointer_citation",
                    "Customer pack source report-pack.json proof_table json_pointer is not covered by citations.",
                    path=str(report_pack_file) if report_pack_file is not None else None,
                    artifact_path=artifact_path,
                    json_pointer=json_pointer,
                    finding_id=proof_row.get("finding_id") or proof_row.get("id"),
                )
                break

    checksum_path = pack_path / "checksums.sha256"
    checksum_line_count = 0
    checksum_files: set[Path] = set()
    try:
        checksum_text = read_run_file(pack_path, "checksums.sha256").decode("utf-8")
    except FileNotFoundError:
        add_issue("missing_checksum_file", "checksums.sha256 is missing.", path=str(checksum_path))
    else:
        for line_number, line in enumerate(checksum_text.splitlines(), start=1):
            text = line.strip()
            if not text:
                continue
            checksum_line_count += 1
            parts = text.split(None, 1)
            if len(parts) != 2:
                add_issue(
                    "invalid_checksum_line",
                    "checksums.sha256 line is not '<sha256>  <path>'.",
                    path=str(checksum_path),
                    line=line_number,
                )
                continue
            expected, relative = parts[0], parts[1].strip()
            relative_path = Path(relative)
            if relative_path.is_absolute():
                add_issue(
                    "absolute_checksum_path",
                    "checksums.sha256 must use paths relative to the pack directory.",
                    path=relative,
                    line=line_number,
                )
                continue
            if ".." in relative_path.parts:
                add_issue(
                    "checksum_path_outside_pack",
                    "checksums.sha256 references a path outside the pack directory.",
                    path=relative,
                    line=line_number,
                )
                continue
            candidate = pack_path / relative_path
            checksum_files.add(candidate.resolve())
            check_file(candidate, expected, source=f"checksums.sha256:{line_number}")
        # The digest of checksums.sha256 is the one a sender passes on, so a file without a line in it is not covered.
        for listed in sorted(listed_paths - checksum_files - {manifest_path.resolve(), checksum_path.resolve()}):
            add_issue(
                "file_not_in_checksums",
                "pack-manifest.json lists a file that has no line in checksums.sha256.",
                path=str(listed),
            )

    if checksum_path.exists():
        listed_paths.add(checksum_path.resolve())

    # The hash manifest the pack carries says what every run artifact was when the run was finalized. The pack's
    # own manifest and checksums sit in the same directory and can be re-hashed together; this cannot, without
    # also changing the manifest digest that was sent separately. It is checked whenever the pack carries it,
    # whatever status the (editable) pack manifest and handoff.json claim: otherwise a pack edited to say its run
    # was "absent" or "mismatch" would skip the one check that the genuine digest makes decisive.
    integrity_status = str(_mapping(source_payload.get("integrity")).get("status") or _mapping(handoff_payload.get("integrity")).get("status") or "")
    bundle_hashes_path = pack_path / "source-artifacts" / "bundle-hashes.json"
    bundle_hashes_sha256 = _sha256_file(bundle_hashes_path, root=pack_path)
    transformed_sources: list[str] = []
    if bundle_hashes_sha256 is None:
        copied_manifest = _mapping(_read_json(pack_path / "source-artifacts" / "run-manifest.json", {}, root=pack_path))
        copied_version = copied_manifest.get("schema_contract_version")
        if integrity_status == "verified":
            add_issue(
                "missing_bundle_hashes",
                "The run was verified against bundle-hashes.json, but the pack carries no copy of it.",
                path=str(bundle_hashes_path),
            )
        elif isinstance(copied_version, str) and copied_version >= BUNDLE_HASHES_SCHEMA_VERSION:
            add_issue(
                "missing_bundle_hashes",
                f"The run was finalized under contract {copied_version}, which writes bundle-hashes.json, "
                "but the pack carries no copy of it.",
                path=str(bundle_hashes_path),
            )
    else:
        if integrity_status != "verified":
            add_issue(
                "source_integrity_status_inconsistent",
                f"The pack carries bundle-hashes.json but its manifest says the run's integrity was "
                f"{integrity_status or 'not recorded'}, not verified.",
                path=str(manifest_path),
                actual=integrity_status or None,
            )
        recorded_digest = _text(
            _mapping(source_payload.get("integrity")).get("manifest_sha256")
            or _mapping(handoff_payload.get("integrity")).get("manifest_sha256")
        )
        if recorded_digest and bundle_hashes_sha256 != recorded_digest:
            add_issue(
                "bundle_hashes_digest_mismatch",
                "source-artifacts/bundle-hashes.json is not the manifest the run was verified against.",
                path=str(bundle_hashes_path),
                expected=recorded_digest,
                actual=bundle_hashes_sha256,
            )
        hash_rows = _bundle_hash_rows(bundle_hashes_path, root=pack_path)
        if hash_rows is None:
            add_issue(
                "invalid_bundle_hashes",
                "source-artifacts/bundle-hashes.json cannot be read as a hash manifest.",
                path=str(bundle_hashes_path),
            )
        else:
            source_root = pack_path / "source-artifacts"
            rows_by_file = {
                file.resolve(): row
                for row in sources
                if (file := _pack_file_path(pack_path, manifest_output_dir, row.get("path"))) is not None
            }
            # Every file under source-artifacts/ is checked, by where it sits and not by what the pack manifest
            # says it is: a copy is the run's artifact only when its bytes are the ones the run was finalized with.
            for current, directories, names in os.walk(str(source_root), followlinks=False):
                directories.sort()
                for name in sorted(names):
                    copied = Path(current) / name
                    if copied.is_symlink() or copied.resolve() not in listed_paths:
                        continue  # a link or an unlisted file is reported as unexpected_file
                    relative = copied.relative_to(source_root).as_posix()
                    if relative == "bundle-hashes.json":
                        continue
                    expected_hash = hash_rows.get(relative)
                    if expected_hash is None:
                        add_issue(
                            "source_artifact_not_in_bundle_hashes",
                            "A copied source artifact is not listed in the pack's bundle-hashes.json.",
                            path=str(copied),
                            source_path=relative,
                        )
                        continue
                    actual_hash = _sha256_file(copied, root=pack_path)
                    if actual_hash == expected_hash:
                        continue
                    row = rows_by_file.get(copied.resolve(), {})
                    if (
                        row.get("transformed") == (_PACK_RELATIVE_PATHS if relative == "run-manifest.json" else _REDACTED_DERIVATIVE)
                        and row.get("source_sha256") == expected_hash
                    ):
                        # The copy is redacted (or has its local paths made pack-relative); the run's own file is the one hashed.
                        # The copy itself is bound only by checksums.sha256 (see --expect-checksums-sha256).
                        transformed_sources.append(relative)
                        continue
                    add_issue(
                        "source_artifact_bundle_hash_mismatch",
                        "A copied source artifact differs from the hash recorded when the run was finalized.",
                        path=str(copied),
                        source_path=relative,
                        expected=expected_hash,
                        actual=actual_hash,
                    )
    # Send these through a separate channel; pass them back as --expect-manifest-sha256, --expect-checksums-sha256 and
    # --expect-pack-manifest-sha256.
    digests = {
        "bundle_hashes_sha256": bundle_hashes_sha256,
        "checksums_sha256": _sha256_file(checksum_path, root=pack_path),
        "pack_manifest_sha256": _sha256_file(manifest_path, root=pack_path),
    }
    for field, label, code in (
        ("bundle_hashes_sha256", "bundle-hashes.json", "expected_manifest_sha256_mismatch"),
        ("checksums_sha256", "checksums.sha256", "expected_checksums_sha256_mismatch"),
        ("pack_manifest_sha256", "pack-manifest.json", "expected_pack_manifest_sha256_mismatch"),
    ):
        if field in expected_digests and digests[field] != expected_digests[field]:
            add_issue(
                code,
                f"The SHA-256 of {label} is not the value that was supplied for it.",
                expected=expected_digests[field],
                actual=digests[field],
            )

    # Nothing may sit in the pack that its manifest does not list: a planted file needs no re-hashing at all.
    if generated or sources:
        for current, directories, names in os.walk(str(pack_path), followlinks=False):
            directories.sort()
            for name in sorted([*directories, *names]):
                candidate = Path(current) / name
                if name == ".DS_Store" or (candidate.is_dir() and not candidate.is_symlink()):
                    continue
                if candidate.is_symlink():
                    add_issue("unexpected_file", "A symbolic link sits in the pack.", path=str(candidate))
                elif candidate.resolve() not in listed_paths:
                    add_issue("unexpected_file", "A file in the pack is not listed in pack-manifest.json.", path=str(candidate))

    notices: list[str] = []
    if transformed_sources and not {"checksums_sha256", "pack_manifest_sha256"} & expected_digests.keys():
        notices.append(
            "The copies under source-artifacts/ are derivatives that bundle-hashes.json does not cover. Without the SHA-256 "
            "of checksums.sha256 received separately (--expect-checksums-sha256), a copy that was edited and re-hashed is "
            "not detected."
        )

    issues = _merge_pack_issues(issues, pack_path)
    return {
        "pack_dir": str(pack_path),
        "pack_manifest_path": str(manifest_path),
        "valid": not issues,
        "issue_count": len(issues),
        "checked_file_count": len(checked_files),
        "checksum_line_count": checksum_line_count,
        "generated_file_count": len(generated),
        "source_artifact_count": len(sources),
        "source_integrity_status": integrity_status or None,
        # Source artifacts copied redacted or with their local paths made pack-relative: tied to the run's file by
        # ``source_sha256`` and, as copied, covered by ``checksums.sha256`` only.
        "transformed_source_artifacts": transformed_sources,
        "digests": digests,
        # The values received separately that were compared, by the name they have in ``digests``; empty when none was given.
        "expected_digests": {
            field: {"expected": value, "matched": digests[field] == value} for field, value in expected_digests.items()
        },
        "notices": notices,
        "issues": issues,
    }
