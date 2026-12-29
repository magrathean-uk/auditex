"""Write the customer pack of a run."""
from __future__ import annotations

import functools
import hashlib
import json
import os
import re
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from typing import Any

from azure_tenant_audit.auth_runtime import local_path_argument, local_path_label
from azure_tenant_audit.bundle_integrity import (
    BUNDLE_HASHES_PATH,
    integrity_failed,
    listed_artifact_paths,
)
from azure_tenant_audit.guarded_io import current_context, guarded_operation
from azure_tenant_audit.output_redaction import (
    PROFILE_CUSTOMER_PACK,
    TEMPORARY_KEY_NOTICE,
    RedactionContext,
    assert_snapshot_stable,
    context_for_run,
    redact_output,
    settle_citations,
)
from azure_tenant_audit.private_io import (
    harden_tree,
    make_private_dirs,
    write_private_bytes,
    write_private_text,
)
from azure_tenant_audit.run_files import UnsafeRunFileError, read_run_file

from .report_ce_plus import ce_plus_practice_run, render_ce_plus_markdown
from .report_handoff import (
    _PACK_VERIFY_COMMAND,
    _audit_quality,
    _handoff_run_status,
    _integrity_line,
    _pack_validation_reference,
    _validation_line,
    enterprise_handoff,
    render_enterprise_handoff_markdown,
)
from .report_ledgers import (
    _handoff_call_lines,
    _pack_evidence_note,
    _safety_lines,
    api_call_inventory,
    permissions_ledger,
    proof_table,
    render_api_call_inventory_markdown,
    render_permissions_ledger_markdown,
    render_proof_table_markdown,
)
from .report_policies import keep_gws_title
from .report_reader import _shown_data
from .report_render import _settle_citations, _with_temporary_key_notice, preview_report
from .report_text import (
    DATA_NOT_RECORDED,
    REPORT_DISCLAIMER,
    _dict_rows,
    _json,
    _mapping,
    _markdown_cell,
    _pack_safe,
    _plural_word,
    _provider_label,
    _read_json,
    _sha256_file,
    _text,
)
from .run_bundle import RunBundle


class BundleIntegrityError(RuntimeError):
    """A customer pack was requested for a bundle that changed since it was finalized, no longer validates or has a hash
    manifest that a customer may not see as it is.

    ``integrity`` is the hash check; ``validation`` is the recomputed validation (empty when it passed).
    """

    def __init__(self, message: str, integrity: Mapping[str, Any], validation: Mapping[str, Any] | None = None) -> None:
        super().__init__(message)
        self.integrity = dict(integrity)
        self.validation = dict(validation or {})


class PackOutputError(RuntimeError):
    """A customer pack was requested into a directory that already holds something that is not a pack."""


def _write_text_artifact(
    path: Path, content: str, context: RedactionContext | None = None, settle: Callable[[str], str] | None = None,
    *, writer: Callable[[Path, str], Any] = write_private_text,
) -> dict[str, Any]:
    # Every generated customer-pack file passes the shared output redaction at the last step; the digest the
    # manifest records is therefore the digest of what the customer receives. ``settle`` lets one payload kind put
    # back its own fixed field names after that pass (``ce_plus.restore_fixed_fields``).
    text = redact_output(content, profile=PROFILE_CUSTOMER_PACK, context=context, markup=True)
    writer(path, settle(text) if settle is not None else text)
    return {
        "path": str(path),
        "name": path.name,
        "size_bytes": path.stat().st_size,
        "sha256": _sha256_file(path),
    }


_CUSTOMER_SAFE_SOURCE_ARTIFACTS: tuple[tuple[str, str], ...] = (
    ("run-manifest.json", "Run identity, selected collectors, contract status, and artifact paths."),
    ("summary.json", "Top-level run summary and collector status."),
    ("data-handling.json", "Read-only, no-content-read, write-action, and scope-risk declaration."),
    ("api-inventory.json", "Endpoint-level API call ledger and safety classification."),
    ("audit-plan.json", "Expected collectors, scope gates, blockers, and quality gate."),
    ("live-readiness.json", "Trusted and untrusted collector surfaces with blocker summary."),
    ("reports/report-pack.json", "Executive report pack, findings, proof table, limitations, and QA."),
    ("validation.json", "Bundle contract validation result."),
    ("ai_context.json", "Bundle context and artifact index for AI tools. It can hold tenant identifiers and personal data."),
    ("bundle-hashes.json", "SHA-256 of every run artifact as it was when the run was finalized."),
)


def _plain_run_file(run_path: Path, relative: str) -> tuple[Path | None, str | None]:
    """The regular file ``relative`` names in the run, or ``(None, reason)``. A link, or a link anywhere on the path, is refused."""
    root = Path(os.path.abspath(run_path))
    candidate = root / relative
    if os.path.islink(candidate):
        return None, "symbolic_link"
    if not candidate.is_file():
        return None, "missing"
    return candidate, None


# The one source artifact that records where the operator ran the audit. It is copied with those paths made
# pack-relative, and says so (``transformed``), so ``verify-pack`` can still tie it to ``bundle-hashes.json``.
_PACK_RELATIVE_PATHS = "pack_relative_paths"
# Every other JSON source artifact is a redacted derivative of the run's own file (customer-pack profile, the run's
# pseudonym key, paths made pack-relative): the private original stays in the run, the pack carries the derivative, and the row
# records the digest of the original (``source_sha256``, the one ``bundle-hashes.json`` lists) and of the copy.
_REDACTED_DERIVATIVE = "customer_pack_redaction"
# The hash manifest is the one artifact that cannot be derived: its bytes are what the run was verified against. It is
# copied verbatim only when the customer-pack redaction leaves it exactly as it is (it holds paths and digests); a
# run whose manifest the redaction would alter gets no pack, because the pack could not be verified.
_VERBATIM_IF_UNCHANGED = frozenset({"bundle-hashes.json"})
# Why the hash manifest leaves a file out (``bundle_integrity``): fixed codes, never a person's name. One string, as in
# ``ce_plus._KNOWN_RULE_REASONS``, because they are values and not field names.
_UNHASHED_REASONS = frozenset("redacted_operator_input append_only_log os_metadata".split())


def _redaction_changes_hash_manifest(payload: Any, run_path: Path, context: RedactionContext | None) -> bool:
    """Whether a customer copy of the hash manifest would need masking, so that it could not be the same file."""
    if isinstance(payload, Mapping) and isinstance(payload.get("excluded"), list):
        payload = {**payload, "excluded": [
            {key: value for key, value in row.items() if key != "reason" or value not in _UNHASHED_REASONS}
            if isinstance(row, Mapping) else row for row in payload["excluded"]]}
    local_free = _relabel_path_fields(_pack_safe(payload, run_path))
    return redact_output(local_free, profile=PROFILE_CUSTOMER_PACK, context=context) != payload


def _pack_relative_run_manifest(payload: Mapping[str, Any], run_path: Path) -> dict[str, Any]:
    """``run-manifest.json`` for a customer: no absolute path of the machine that ran the audit.

    Paths below the run become run-relative and ``run_dir`` the run folder name (as in the handoff). Paths the
    run was given elsewhere (the waiver file, the command line) keep only their file name.
    """
    safe = _pack_payload(payload, run_path)
    if "run_dir" in payload:
        safe["run_dir"] = run_path.name
    if isinstance(safe.get("command_line"), list):
        safe["command_line"] = [local_path_argument(item) for item in safe["command_line"]]
    return _relabel_path_fields(safe)


_PATH_FIELD = re.compile(r"(?:path|dir|directory|file)s?$", re.IGNORECASE)


def _relabel_path_fields(value: Any, key: str = "") -> Any:
    """Every absolute path under a path-named key (``waiver_path``, a nested ``input_path``), at any depth, as
    ``<local-path>/<name>``; run-relative references and every other value are unchanged."""
    if isinstance(value, Mapping):
        return {item_key: _relabel_path_fields(item, str(item_key)) for item_key, item in value.items()}
    if isinstance(value, list):
        return [_relabel_path_fields(item, key) for item in value]
    return local_path_label(value) if _PATH_FIELD.search(key) else value


def _copy_source_artifact(
    run_path: Path,
    output_root: Path,
    relative: str,
    purpose: str,
    listed: set[str] | None = None,
    context: RedactionContext | None = None,
    admit: Callable[[Path], None] | None = None,
    text_writer: Callable[[Path, str], Any] = write_private_text,
    bytes_writer: Callable[[Path, bytes], Any] = write_private_bytes,
) -> dict[str, Any]:
    """Copy one run artifact into the pack as a private file.

    A link is never followed. When the run has a hash manifest (``listed`` is its path set), only a file the
    manifest names is copied: the pack vouches for what the run produced, not for what was added later.
    Nothing is copied raw. ``run-manifest.json`` records the operator's absolute run path, which a pack for a
    customer must not carry, so its copy has paths made pack-relative (``transformed: "pack_relative_paths"``);
    every other JSON artifact is a redacted derivative under the customer-pack profile
    (``transformed: "customer_pack_redaction"``), because the originals hold identifiers and free text a customer
    file must not (the report pack keeps GUIDs and names so its references resolve inside the run; that is a private
    working property). A transformed row has ``source_sha256``, the digest of the run's own file (the one
    ``bundle-hashes.json`` lists), and ``sha256``, the digest of the copy. The hash manifest is copied verbatim only
    when redaction would not change it, else it is left out (``skipped_reason``). With a temporary key (a keyless
    run) every redacted JSON object copy gains the top-level ``pseudonym_notice``; the verbatim hash manifest holds no
    pseudonym and stays byte for byte, as ``verify-pack`` requires. ``admit`` is called with the destination just
    before it is written (a pack rebuild's check that it may replace what is there).
    """
    temporary = context is not None and context.temporary_key
    relative_path = Path(relative)
    if (relative_path.is_absolute() or relative_path.drive or ".." in relative_path.parts or "\\" in relative):
        return {"source_path": "<refused>", "purpose": purpose, "present": False,
                "customer_safe": False, "skipped_reason": "unsafe_input"}
    if relative_path.as_posix().startswith("operator-inputs/"):
        return {"source_path": relative, "purpose": purpose, "present": False,
                "customer_safe": False, "skipped_reason": "redacted_operator_input"}
    source, reason = _plain_run_file(run_path, relative)
    row: dict[str, Any] = {
        "source_path": relative,
        "purpose": purpose,
        "present": False,
        "customer_safe": True,
    }
    if source is None:
        if reason != "missing":
            row["skipped_reason"] = reason
            row["customer_safe"] = False
        return row
    if listed is not None and relative != "bundle-hashes.json" and relative not in listed:
        row["skipped_reason"] = "not_in_bundle_hashes"
        return row
    destination = output_root / relative
    admit_destination = admit if admit is not None else (lambda _path: None)
    guard_root = Path(os.path.abspath(run_path))
    try:
        source_bytes = read_run_file(guard_root, relative)
        payload = json.loads(source_bytes.decode("utf-8"))
    except (OSError, ValueError):
        payload = None
    if relative == "run-manifest.json" and isinstance(payload, Mapping):
        row["source_sha256"] = hashlib.sha256(source_bytes).hexdigest()
        row["transformed"] = _PACK_RELATIVE_PATHS
        manifest_copy = _settle_citations(
            redact_output(_pack_relative_run_manifest(payload, run_path), profile=PROFILE_CUSTOMER_PACK, context=context)
        )
        if temporary:
            manifest_copy = {**manifest_copy, "pseudonym_notice": TEMPORARY_KEY_NOTICE}
        admit_destination(destination)
        text_writer(destination, json.dumps(manifest_copy, indent=2, ensure_ascii=False) + "\n")
    elif isinstance(payload, (Mapping, list)):
        if relative in _VERBATIM_IF_UNCHANGED:
            if _redaction_changes_hash_manifest(payload, run_path, context):
                row["customer_safe"] = False
                row["skipped_reason"] = "redaction_would_change_hash_manifest"
                return row
            # Copy the same bytes that passed the redaction check, not a reopened path.
            admit_destination(destination)
            bytes_writer(destination, source_bytes)
        else:
            local_free = _relabel_path_fields(
                _pack_payload(payload, run_path) if isinstance(payload, Mapping) else _pack_safe(payload, run_path)
            )
            derived = settle_citations(redact_output(local_free, profile=PROFILE_CUSTOMER_PACK, context=context))
            row["source_sha256"] = hashlib.sha256(source_bytes).hexdigest()
            row["transformed"] = _REDACTED_DERIVATIVE
            if temporary and isinstance(derived, Mapping):
                derived = {**derived, "pseudonym_notice": TEMPORARY_KEY_NOTICE}
            admit_destination(destination)
            text_writer(destination, json.dumps(derived, indent=2, ensure_ascii=False) + "\n")
    else:
        # Not JSON the product can parse and redact as structure: nothing is copied (a customer file is never raw).
        row["customer_safe"] = False
        row["skipped_reason"] = "not_redactable_json"
        return row
    row.update(
        {
            "present": True,
            "path": str(destination),
            "size_bytes": destination.stat().st_size,
            "sha256": _sha256_file(destination),
        }
    )
    return row


def _pack_relative(pack_dir: Path, path: str | Path) -> str:
    try:
        return str(Path(path).relative_to(pack_dir))
    except ValueError:
        return str(path)


def _pack_file_path(pack_dir: Path, manifest_output_dir: Path, value: Any) -> Path | None:
    """Where a manifest row's file sits in the pack now.

    Packs write pack-relative paths (``handoff.md``) with ``output_dir`` ``.``. Packs written before that
    carry the paths as the writer was given them, absolute or relative to its working directory; they are
    re-rooted on ``pack_dir`` so a pack that was moved still verifies.
    """
    if not value or "\0" in str(value):
        return None
    path = Path(str(value))
    if ".." in path.parts:
        return None
    if path.is_absolute():
        try:
            return pack_dir / path.relative_to(manifest_output_dir)
        except ValueError:
            return None
    if manifest_output_dir.parts:
        try:
            return pack_dir / path.relative_to(manifest_output_dir)
        except ValueError:
            pass
    return pack_dir / path


def _render_pack_readme(manifest: Mapping[str, Any], *, run_status: str = DATA_NOT_RECORDED) -> str:
    source = _mapping(manifest.get("source"))
    tenant = _mapping(source.get("tenant"))
    validation_summary = _mapping(source.get("validation_summary"))
    safety = _mapping(source.get("safety"))
    quality = _mapping(source.get("quality"))
    counts = _mapping(source.get("counts"))
    reviewer_summary = _mapping(source.get("reviewer_summary"))
    generated = _dict_rows(manifest.get("generated_files"))
    sources = _dict_rows(manifest.get("source_artifacts"))
    included = [_text(row.get("source_path")) for row in sources if row.get("present")]
    has_ce_plus = any(_text(row.get("path")).endswith("ce-plus-practice.md") for row in generated)
    platform = _text(tenant.get("platform")).strip()
    limitation_count = quality.get("coverage_gap_count")
    blocker_count = quality.get("blocker_count")
    stale_count = quality.get("stale_accepted_risk_count")
    lines = [
        "# Auditex Customer Pack",
        "",
        REPORT_DISCLAIMER,
        "",
        f"- Run ID: {_markdown_cell(tenant.get('run_id')) or DATA_NOT_RECORDED}",
        f"- Run date: {_markdown_cell(tenant.get('created_utc')) or DATA_NOT_RECORDED}",
        f"- Provider: {_provider_label(platform) if platform else DATA_NOT_RECORDED}",
        "- Handling: customer pack profile (identifiers masked for sharing)",
        f"- Status: {_markdown_cell(manifest.get('handoff_status'))}",
        f"- Run status: {_markdown_cell(run_status)}",
        f"- Readiness: {_markdown_cell(quality.get('live_readiness')) or 'not recorded'}",
        f"- Known limitations: {_markdown_cell(_shown_data(limitation_count, count=True))}; blockers: "
        f"{_markdown_cell(_shown_data(blocker_count, count=True))}; stale accepted risks: "
        f"{_markdown_cell(_shown_data(stale_count, count=True))} (details in `handoff.md`)",
        "",
        "## Verify This Pack First",
        "",
        f"1. Run `{_PACK_VERIFY_COMMAND}` (it needs only this pack, not the original run). It checks that the pack's own "
        "files match their checksums in `checksums.sha256`; this is file verification and is separate from the audit outcome, and separate from the run "
        "integrity line below, which rests on the run's `bundle-hashes.json`.",
        "2. Optional independent check, also needing only this pack: compute the SHA-256 of a file yourself and compare it "
        "with its line in `checksums.sha256`. The pack carries its own checksums, so where origin matters compare the "
        "`digests` that command prints with values you received through a separate channel, or pass them as "
        "`--expect-manifest-sha256`, `--expect-checksums-sha256` and `--expect-pack-manifest-sha256`.",
        "",
        "## Audit Outcome",
        "",
        f"- Tenant: {_markdown_cell(tenant.get('name'))}",
        f"- Platform: {_markdown_cell(tenant.get('platform'))}",
        f"- Validation: {_validation_line(validation_summary)}",
        f"- Validation result file: {_pack_validation_reference(included)}",
        f"- Run integrity: {_markdown_cell(_integrity_line(_mapping(source.get('integrity'))))}",
        *_safety_lines(safety),
        f"- Audit quality: {_audit_quality(quality)}",
        f"- Findings: {_markdown_cell(counts.get('findings'))}",
        *_handoff_call_lines(counts, safety, source.get("selected_collectors") or []),
        f"- Reviewer prove-this rows: {_markdown_cell(_mapping(reviewer_summary.get('counts')).get('prove_this'))}",
        "",
        "## Read These Files",
        "",
        "1. Read `handoff.md`: limitations, blockers and stale accepted risks come before the file inventory.",
        "2. Review `report.md` for the report and reviewer index.",
        "3. Review `api-calls.md`: the declared calls and, where the run has a transport ledger, every Graph request and command the audit log observed, with any call outside the declared set.",
        "4. Review `permissions.md` for required and missing scopes.",
        "5. Review `proof-table.md` for finding-to-evidence rows.",
        *(["6. Review `ce-plus-practice.md` for the CE+ practice run: evidence observed and proof still needed per "
           "Cyber Essentials requirement (not an assessment)."] if has_ce_plus else []),
        "",
        "Commands in `handoff.md` and `report.md` that name the run directory (`auditex report render`, `api-calls`, "
        "`proof-table`, `handoff`) need the original run, which this pack does not contain.",
        "",
        "## Generated Files",
        "",
        "| File | SHA-256 |",
        "| --- | --- |",
    ]
    pack_dir = Path(str(manifest.get("output_dir") or "."))
    for row in generated:
        lines.append(f"| {_markdown_cell(_pack_relative(pack_dir, row.get('path')))} | {_markdown_cell(row.get('sha256'))} |")
    received = [row for row in sources if row.get("present")]
    withheld = [row for row in sources if not row.get("present")]
    lines.extend(["", "## Source Artifacts Received", "",
                  "Redacted derivatives of the run's own files (or, for the hash manifest, a verbatim copy), "
                  "under `source-artifacts/`.", "", "| File | SHA-256 | Purpose |", "| --- | --- | --- |"])
    for row in received:
        file_path = row.get("path") or row.get("source_path")
        lines.append(
            "| " + " | ".join([_markdown_cell(_pack_relative(pack_dir, file_path)), _markdown_cell(row.get("sha256")),
                                _markdown_cell(row.get("purpose"))]) + " |"
        )
    if not received:
        lines.append("|  |  | No run artifacts were copied into this pack. |")
    lines.extend(["", "## Not In This Pack", "", _pack_evidence_note(included)])
    if withheld:
        lines.extend(["", "These run files are unavailable here: they stay with the original run (or were refused), and "
                      "nothing in this pack points to them as files you hold.", "",
                      "| File in the run | Why it is not here | Purpose |", "| --- | --- | --- |"])
        for row in withheld:
            lines.append("| " + " | ".join([
                _markdown_cell(row.get("source_path") or row.get("path")),
                _markdown_cell(row.get("skipped_reason") or "not present in the run"),
                _markdown_cell(row.get("purpose"))]) + " |")
    transformed = [row for row in sources if row.get("transformed")]
    if transformed:
        lines.extend(
            [
                "",
                "The files under `source-artifacts/` are derivatives of the run's own files: `run-manifest.json` has the paths "
                "of the machine that ran the audit made pack-relative and every other JSON file has its tenant identifiers "
                "and free text redacted (the originals stay in the run). `pack-manifest.json` records the SHA-256 of the "
                "run's own file as `source_sha256` (the value `bundle-hashes.json` lists); as copied, each file is covered "
                "by `checksums.sha256`.",
            ]
        )
    return "\n".join(lines) + "\n"


def _write_checksums(pack_dir: Path, rows: list[dict[str, Any]], *, writer: Callable[[Path, str], Any] = write_private_text) -> dict[str, Any]:
    """Write checksums for rows whose paths are already relative to the pack."""
    lines = []
    for row in rows:
        digest = row.get("sha256")
        path = row.get("path")
        if digest and path:
            lines.append(f"{digest}  {path}")
    lines.sort()
    return _write_text_artifact(pack_dir / "checksums.sha256", "\n".join(lines) + ("\n" if lines else ""), writer=writer)


_PACK_KIND = "auditex_enterprise_handoff_pack"


def _pack_payload(payload: Mapping[str, Any], run_path: Path) -> dict[str, Any]:
    safe = _pack_safe(dict(payload), run_path)
    if "run_dir" in safe:
        safe["run_dir"] = run_path.name
    return safe


def _settle_ce_plus_json(payload: Mapping[str, Any], text: str) -> str:
    """The CE+ pack JSON after the final text pass, with the payload's own fixed vocabulary put back
    (``ce_plus.restore_fixed_fields``, walked in the file's own key order); text that no longer parses stays as it is."""
    from .ce_plus import restore_fixed_fields

    try:
        written = json.loads(text)
    except ValueError:
        return text
    return _json(restore_fixed_fields(json.loads(_json(payload)), written)) + "\n"


def _previous_pack_paths(target_dir: Path, previous: Mapping[str, Any]) -> set[str]:
    """Pack-relative POSIX paths the previous pack lists as its own: its manifest's generated files and copied source
    artifacts, the lines of its ``checksums.sha256`` and the manifest itself. An absolute path an earlier version wrote
    counts when it lies in this directory; anything else that is not a plain relative path is ignored."""
    from pathlib import PurePosixPath

    candidates: list[Any] = ["pack-manifest.json"]
    for key in ("generated_files", "source_artifacts"):
        candidates.extend(row.get("path") for row in _dict_rows(previous.get(key)))
    checksums = target_dir / "checksums.sha256"
    if checksums.is_file() and not checksums.is_symlink():
        for line in checksums.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split(None, 1)
            if len(parts) == 2:
                candidates.append(parts[1].strip())
    roots = [Path(os.path.abspath(target_dir)), target_dir.resolve()]
    known: set[str] = set()
    for path in candidates:
        if not isinstance(path, str) or not path or "\x00" in path:
            continue
        pure = PurePosixPath(path)
        if pure.is_absolute():
            for root in roots:
                try:
                    pure = PurePosixPath(Path(path).relative_to(root).as_posix())
                    break
                except ValueError:
                    continue
            else:
                continue
        if ".." in pure.parts or not pure.parts:
            continue
        known.add(pure.as_posix())
    return known


def _unlisted_pack_items(target_dir: Path, known: set[str]) -> list[str]:
    """Items in ``target_dir`` the previous pack does not list, pack-relative and sorted. A link always counts, a
    folder counts unless it holds a listed file; nothing is followed or changed."""
    from pathlib import PurePosixPath

    folders = {parent.as_posix() for path in known for parent in PurePosixPath(path).parents if parent.parts}
    extra: list[str] = []
    for dirpath, dirnames, filenames in os.walk(target_dir, followlinks=False):
        here = Path(dirpath)
        for name in dirnames:
            relative = (here / name).relative_to(target_dir).as_posix()
            if (here / name).is_symlink() or relative not in folders:
                extra.append(relative)
        dirnames[:] = [name for name in dirnames if (here / name).relative_to(target_dir).as_posix() not in extra]
        for name in filenames:
            relative = (here / name).relative_to(target_dir).as_posix()
            if (here / name).is_symlink() or relative not in known:
                extra.append(relative)
    return sorted(extra)


def _pack_entry_sha256(path: Path) -> str | None:
    """SHA-256 of a regular file reached without following a link, or ``None`` (a link, a folder, unreadable)."""
    import stat

    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        digest = hashlib.sha256()
        while block := os.read(fd, 1024 * 1024):
            digest.update(block)
        return digest.hexdigest()
    except OSError:
        return None
    finally:
        os.close(fd)


class _PackRebuild:
    """The entries of a previous pack a rebuild may replace or remove, each with the SHA-256 it had when checked.

    A rebuild touches nothing else. Before each write ``admit`` re-reads the destination: a file that was not there
    when the folder was checked, or a listed one whose bytes changed since, is refused and left as it is. After the
    writes ``remove_leftovers`` removes the listed entries the new pack did not rewrite (a source artifact the run
    no longer has, an earlier run's CE+ practice files), each re-verified first, and then any folder of the previous
    pack left empty. Anything that appeared later at a path the new pack does not write stays where it is.
    """

    def __init__(self, target_dir: Path, verified: Mapping[str, str] | None = None) -> None:
        self.target_dir = target_dir
        self.verified = dict(verified or {})
        self.written: set[str] = set()
        self.new: set[str] = set()

    def _relative(self, path: Path) -> str:
        return Path(os.path.abspath(path)).relative_to(Path(os.path.abspath(self.target_dir))).as_posix()

    def _check(self, relative: str) -> bool:
        path = self.target_dir / relative
        if not os.path.lexists(path):
            return False
        if relative not in self.verified:
            raise PackOutputError(
                f"refusing to write a customer pack: '{relative}' appeared in the pack folder after the folder was "
                "checked; it was left as it is. Move it out, or choose a new, empty output folder"
            )
        if _pack_entry_sha256(path) != self.verified[relative]:
            raise PackOutputError(
                f"refusing to write a customer pack: '{relative}' changed after the folder was checked; it was left "
                "as it is. Move it out, or choose a new, empty output folder"
            )

        return True

    def admit(self, path: Path) -> None:
        relative = self._relative(path)
        if relative not in self.written:
            if not self._check(relative):
                self.new.add(relative)
            self.written.add(relative)

    def _write(self, path: Path, data: str | bytes) -> None:
        relative = self._relative(path)
        try:
            if isinstance(data, str):
                write_private_text(path, data, no_clobber=relative in self.new)
            else:
                write_private_bytes(path, data, no_clobber=relative in self.new)
        except FileExistsError:
            raise PackOutputError(
                f"refusing to write a customer pack: '{relative}' appeared in the pack folder after the folder was "
                "checked; it was left as it is. Move it out, or choose a new, empty output folder"
            ) from None

    def withdraw(self, path: Path) -> None:
        """A destination admitted but not written after all: a listed copy there is a leftover again."""
        self.written.discard(self._relative(path))
        self.new.discard(self._relative(path))

    def remove_leftovers(self, still_to_write: Iterable[str] = ()) -> None:
        """Remove the listed entries neither written nor named in ``still_to_write`` (pack-relative paths the
        rebuild writes later, each admitted then)."""
        from pathlib import PurePosixPath

        from azure_tenant_audit.guarded_io import remove_guarded_output

        leftovers = sorted(set(self.verified) - self.written - set(still_to_write))
        for relative in leftovers:
            self._check(relative)
            remove_guarded_output(self.target_dir / relative, field="output-dir")
        folders = {parent for relative in self.verified for parent in PurePosixPath(relative).parents if parent.parts}
        for folder in sorted(folders, key=lambda item: len(item.parts), reverse=True):
            path = self.target_dir / folder.as_posix()
            if path.is_dir() and not path.is_symlink():
                try:
                    path.rmdir()  # only an empty folder goes
                except OSError:
                    pass


def _prepare_pack_directory(target_dir: Path) -> _PackRebuild:
    """Create the pack directory, or reuse one that is empty or holds only a pack written earlier.

    Anything else is refused before anything is changed: files a previous owner left would sit next to the pack's
    own and look like part of it, and a file an operator added to a pack must never be lost to a rebuild. A
    previous pack is reused only when every item in the directory is one its own manifest or checksums list. Nothing
    is removed here: the result names the listed entries with their digests, and the rebuild replaces or removes
    exactly those, each re-verified at that moment (``_PackRebuild``).
    """
    if target_dir.is_symlink() or (target_dir.exists() and not target_dir.is_dir()):
        raise UnsafeRunFileError("output-dir")
    if not target_dir.exists():
        make_private_dirs(target_dir)
        return _PackRebuild(target_dir)
    if not any(target_dir.iterdir()):
        return _PackRebuild(target_dir)
    previous = _mapping(_read_json(target_dir / "pack-manifest.json", {}))
    if previous.get("kind") != _PACK_KIND:
        raise PackOutputError("refusing to write a customer pack: destination holds other files; use a new directory")
    known = _previous_pack_paths(target_dir, previous)
    # Digests first, then the check that nothing else is there: a listed file edited between the two no longer
    # matches its digest, and one that appears after the digests were taken is not a verified entry.
    verified: dict[str, str] = {}
    for relative in sorted(known):
        digest = _pack_entry_sha256(target_dir / relative)
        if digest is not None:
            verified[relative] = digest
    extra = _unlisted_pack_items(target_dir, known)
    if extra:
        more = f" and {len(extra) - 1} more" if len(extra) > 1 else ""
        raise PackOutputError(
            f"refusing to write a customer pack: the existing pack folder holds '{extra[0]}'{more}, which its pack does "
            "not list; nothing was changed. Move that out, or choose a new, empty output folder"
        )
    return _PackRebuild(target_dir, verified)


@guarded_operation
def write_enterprise_handoff_pack(run_dir: str | Path, output_dir: str | Path) -> dict[str, Any]:
    run_path = Path(run_dir)
    target_dir = Path(output_dir)
    current_context().bind_run(run_path)

    # Validation reads normalised files too, so discovery must run first.
    redaction = context_for_run(run_path)
    redact_output({}, profile=PROFILE_CUSTOMER_PACK, context=redaction)
    assert_snapshot_stable(run_path, redaction.snapshot)
    handoff_payload = enterprise_handoff(run_path)
    integrity = _mapping(handoff_payload.get("integrity"))
    recomputed = _mapping(_mapping(handoff_payload.get("contract")).get("recomputed"))
    # A pack vouches for the bundle it was built from: refuse one that changed since it was finalized
    # (a link, or an unlisted file where the product reads, counts as a change), and one that does not
    # validate as it stands (whatever validation.json recorded).
    if integrity_failed(integrity):
        raise BundleIntegrityError(
            f"refusing to create a customer pack from {run_path}: {integrity.get('summary')}",
            integrity,
            recomputed if recomputed.get("valid") is False else None,
        )
    if recomputed.get("valid") is False:
        raise BundleIntegrityError(
            f"refusing to create a customer pack from {run_path}: {recomputed.get('summary')}",
            integrity,
            recomputed,
        )
    # The pack needs the hash manifest to verify, and it cannot carry a masked one: refuse now, not after writing.
    hash_manifest = _read_json(run_path / BUNDLE_HASHES_PATH, None, root=run_path)
    if hash_manifest is not None and _redaction_changes_hash_manifest(hash_manifest, run_path, redaction):
        names = [path for path in sorted(listed_artifact_paths(run_path) or ())
                 if redact_output(path, profile=PROFILE_CUSTOMER_PACK, context=redaction) != path]
        raise BundleIntegrityError(
            f"refusing to create a customer pack from {run_path}: {BUNDLE_HASHES_PATH} holds text that is masked for a "
            "customer, and without an unchanged copy of it the pack could never be verified"
            + (f" ({_plural_word(len(names), 'file name')}, first: {names[0]})" if names else "")
            + (". The run name holds an identifier: run the audit again with another --run-name"
               if redact_output(run_id := _mapping(hash_manifest).get("run_id"), profile=PROFILE_CUSTOMER_PACK, context=redaction) != run_id
               else ""),
            integrity,
        )
    # Everything the pack carries is pack-relative, free of the operator's local paths and passes the shared
    # output redaction (customer-pack profile) with the run's pseudonym key, so references stay consistent.
    rebuild = _prepare_pack_directory(target_dir)

    def pack_payload(
        payload: Mapping[str, Any], settle: Callable[[Any, Any], Any] | None = None
    ) -> dict[str, Any]:
        safe = _pack_payload(payload, run_path)
        redacted = redact_output(safe, profile=PROFILE_CUSTOMER_PACK, context=redaction)
        settled = _settle_citations(settle(safe, redacted) if settle is not None else redacted)
        # A keyless run's pack says in each file that its pseudonyms come from a temporary key.
        return {**settled, "pseudonym_notice": TEMPORARY_KEY_NOTICE} if redaction.temporary_key else settled

    handoff_payload = pack_payload(handoff_payload)
    integrity = _mapping(handoff_payload.get("integrity"))
    api_payload = pack_payload(api_call_inventory(run_path))
    permissions_payload = pack_payload(permissions_ledger(run_path))
    proof_payload = pack_payload(proof_table(run_path))
    # The report is redacted as structure under the customer-pack profile before it is rendered (the free-text keys
    # cannot be recognised in Markdown); the shareable preview is never the source of a customer file.
    rendered_report = _pack_safe(
        preview_report(run_dir=str(run_path), format_name="md", profile=PROFILE_CUSTOMER_PACK)["content"], run_path
    )

    def generated_row(name: str, content: str, settle: Callable[[str], str] | None = None) -> dict[str, Any]:
        if name.endswith(".md") and name != "report.md":  # the report carries its own notice (preview_report)
            content = _with_temporary_key_notice(content, "md", redaction)
        rebuild.admit(target_dir / name)
        row = _write_text_artifact(target_dir / name, content, redaction, settle, writer=rebuild._write)
        row["path"] = name
        return row

    generated = [
        generated_row("handoff.json", _json(handoff_payload) + "\n"),
        # The final pass of the pack's report keeps the Google section title, as the preview did.
        generated_row("report.md", rendered_report, lambda text: keep_gws_title(
            rendered_report, text, PROFILE_CUSTOMER_PACK, redaction)),
        generated_row("api-calls.md", render_api_call_inventory_markdown(api_payload)),
        generated_row("api-calls.json", _json(api_payload) + "\n"),
        generated_row("permissions.md", render_permissions_ledger_markdown(permissions_payload)),
        generated_row("permissions.json", _json(permissions_payload) + "\n"),
        generated_row("proof-table.md", render_proof_table_markdown(proof_payload, pack=True)),
        generated_row("proof-table.json", _json(proof_payload) + "\n"),
    ]
    # The CE+ practice run joins the pack only for a run whose report pack carries the Cyber Essentials section. No
    # as-of date: the evidence date is shown and its age reads "not established", so a re-written pack is identical.
    _, report_pack_payload = RunBundle(run_path).report_pack()
    frameworks = _mapping(_mapping(_mapping(report_pack_payload).get("baseline_alignment")).get("frameworks"))
    if isinstance(frameworks.get("cyber_essentials"), Mapping):
        from .ce_plus import restore_fixed_fields

        ce_plus_payload = pack_payload(ce_plus_practice_run(run_path, as_of=None), settle=restore_fixed_fields)
        generated.extend([
            generated_row("ce-plus-practice.md", render_ce_plus_markdown(ce_plus_payload)),
            generated_row(
                "ce-plus-practice.json", _json(ce_plus_payload) + "\n", functools.partial(_settle_ce_plus_json, ce_plus_payload)
            ),
        ])
    source_dir = target_dir / "source-artifacts"
    listed = listed_artifact_paths(run_path)
    source_artifacts = []
    for relative, purpose in _CUSTOMER_SAFE_SOURCE_ARTIFACTS:
        row = _copy_source_artifact(run_path, source_dir, relative, purpose, listed, redaction, admit=rebuild.admit,
                                    text_writer=rebuild._write, bytes_writer=rebuild._write)
        if row.get("path"):
            row["path"] = f"source-artifacts/{relative}"
        else:
            rebuild.withdraw(source_dir / relative)
        source_artifacts.append(row)
    # The handoff names the files this pack really holds, so it is written once the source copies are settled; it keeps
    # its place first in the manifest.
    pack_included = [row["source_path"] for row in source_artifacts if row.get("present") and row.get("source_path")]
    generated.insert(0, generated_row("handoff.md", render_enterprise_handoff_markdown(
        handoff_payload, pack_included=pack_included)))
    # The README, checksums and manifest are written last; the earlier pack's copies stay until each is replaced.
    rebuild.remove_leftovers(still_to_write=("README.md", "checksums.sha256", "pack-manifest.json"))
    manifest = {
        "schema_version": "2026-10-22",
        "kind": _PACK_KIND,
        "path_style": "pack_relative",
        "run_dir": run_path.name,
        "output_dir": ".",
        "handoff_status": handoff_payload.get("handoff_status"),
        "source": {
            "tenant": handoff_payload.get("tenant"),
            "contract": handoff_payload.get("contract"),
            "integrity": integrity,
            "validation_summary": handoff_payload.get("validation_summary"),
            "safety": handoff_payload.get("safety"),
            "quality": handoff_payload.get("quality"),
            "counts": handoff_payload.get("counts"),
            "selected_collectors": handoff_payload.get("selected_collectors"),
            "reviewer_summary": handoff_payload.get("reviewer_summary"),
            "accepted_risks": handoff_payload.get("accepted_risks"),
            "permissions": {
                "counts": permissions_payload.get("counts"),
                "missing_permissions": permissions_payload.get("missing_permissions"),
            },
        },
        "generated_files": generated,
        "source_artifacts": source_artifacts,
    }
    rebuild.admit(target_dir / "README.md")
    readme = _write_text_artifact(
        target_dir / "README.md", _with_temporary_key_notice(
            _render_pack_readme(manifest, run_status=_handoff_run_status(handoff_payload)), "md", redaction), redaction,
        writer=rebuild._write,
    )
    readme["path"] = "README.md"
    manifest["generated_files"].append(readme)
    rebuild.admit(target_dir / "checksums.sha256")
    checksum = _write_checksums(
        target_dir,
        [*manifest["generated_files"], *[row for row in source_artifacts if row.get("present")]],
        writer=rebuild._write,
    )
    checksum["path"] = "checksums.sha256"
    manifest["generated_files"].append(checksum)
    manifest_path = target_dir / "pack-manifest.json"
    manifest["pack_manifest_path"] = "pack-manifest.json"
    assert_snapshot_stable(run_path, redaction.snapshot)
    safe_manifest = _settle_citations(redact_output(manifest, profile=PROFILE_CUSTOMER_PACK, context=redaction))
    # ``verify-pack`` reads these fixed codes, so an account called Handoff or Customer must not rename them.
    safe_manifest["kind"] = _PACK_KIND
    for row, written in zip(safe_manifest["source_artifacts"], source_artifacts, strict=True):
        if "transformed" in written:
            row["transformed"] = written["transformed"]
    notice = {"pseudonym_notice": TEMPORARY_KEY_NOTICE} if redaction.temporary_key else {}
    rebuild.admit(manifest_path)
    rebuild._write(manifest_path, _json({**safe_manifest, **notice}) + "\n")
    harden_tree(target_dir)
    result = redact_output(
        {**safe_manifest, "pack_dir": str(target_dir), "pack_manifest_path": str(manifest_path)},
        profile=PROFILE_CUSTOMER_PACK,
        context=redaction,
    )
    return {**result, **notice}
