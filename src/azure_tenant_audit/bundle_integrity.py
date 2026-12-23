"""The bundle hash manifest: a SHA-256 for every eligible artifact of a finalized run.

``finalize_bundle_contract`` writes ``bundle-hashes.json`` as its last step. Handoff, the explorer
and customer-pack creation recompute the hashes and compare them, so a bundle edited after it was
finalized is reported (and a customer pack is refused) instead of being passed on as it was.

The manifest hashes files except itself, append-only logs and the named private operator inputs.
Private inputs are listed only by path and exclusion reason, without hashes or byte lengths.
Files added later are reported as ``unlisted``. Three kinds of added
file fail the check, because consumers (handoff, the customer pack, the gates, the explorer) would read
them as if the run had produced them:

* a symbolic link anywhere in the run, which is neither hashed nor followed;
* an unlisted file at a path consumers read (the run root, ``normalized/``, ``findings/``,
  ``blockers/``, ``reports/``, ``ai_safe/``), unless it is a named post-finalization output such as the
  explorer page or a rendered report; and
* an unlisted SQLite sidecar (``-wal``, ``-shm``, ``-journal``) beside ``index/evidence.sqlite``. The
  evidence index is closed before it is hashed, so a sidecar that turns up later was not part of the
  hashed index and SQLite would replay it over the hashed file. Consumers open the index read-only and
  refuse to read it while a sidecar sits beside it (``azure_tenant_audit.evidence_db``).

Named post-finalization outputs stay unhashed on purpose: writing them into ``bundle-hashes.json`` would
change the digest of the manifest after it was handed over. The handoff lists them as a limitation instead.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import unicodedata
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .evidence_refs import HASH_ALGORITHM
from .output_redaction import PSEUDONYM_KEY_PATH
from .partner_domains import BUNDLE_PATH as PARTNER_DOMAINS_PATH
from .partner_domains import KEY_PATH as PARTNER_DOMAINS_KEY_PATH
from .run_files import hash_run_file, read_run_file
from .sensitive_users import BUNDLE_PATH, KEY_PATH

BUNDLE_HASHES_PATH = "bundle-hashes.json"
BUNDLE_HASHES_SCHEMA_VERSION = "2026-10-22"
EVIDENCE_DB_PATH = "index/evidence.sqlite"
PRIVATE_ROW_MESSAGE = (
    "bundle-hashes.json lists a private operator input with a fingerprint; the manifest is refused."
)

# Files that change after finalization by design. They are named in the manifest, not hashed.
_APPEND_ONLY_LOGS = frozenset({"audit-log.jsonl", "audit-command-log.jsonl", "audit-debug.log"})
_SIDECAR_SUFFIXES = ("-wal", "-shm", "-journal")
EVIDENCE_DB_SIDECARS = tuple(f"{EVIDENCE_DB_PATH}{suffix}" for suffix in _SIDECAR_SUFFIXES)
_IGNORED_NAMES = frozenset({".DS_Store"})
_PRIVATE_OPERATOR_INPUTS = frozenset({
    BUNDLE_PATH, KEY_PATH, PARTNER_DOMAINS_PATH, PARTNER_DOMAINS_KEY_PATH, PSEUDONYM_KEY_PATH, "operator-inputs/.gitignore",
})
_LIST_LIMIT = 100
# Leftover temporary files of the private operator-input writers (a crash can skip their cleanup). They hold
# list or key bytes, so they are named by path and reason only and never read. Current form
# ``.<name>.<24 hex>.tmp``; the older private writer used ``.<name>.<pid>.tmp``. A suffix-free ``.<name>.tmp`` is
# not a private-writer form. Only these exact names (``fullmatch``, so a trailing newline does not qualify)
# directly under ``operator-inputs`` qualify; any other file there is still hashed or reported unlisted.
_PRIVATE_TEMPORARY = re.compile(
    r"\.(?:sensitive-users\.txt|sensitive-users\.key|partner-domains\.txt|partner-domains\.key|pseudonym\.key|\.gitignore)"
    r"\.(?:[0-9a-f]{24}|[0-9]{1,10})\.tmp"
)

# Outputs written on request after finalisation, outside the original seal.
# Optional model assessment JSON and the local answer (``auditex explain``) are checked by contract validation when
# present; the product re-checks the local answer against the run whenever it reads it.
# ``model_assessment_prompts.jsonl`` is no longer written by any command; bundles from older runs may still carry
# it, so it stays accepted as an unhashed post-finalisation file.
_LEGACY_POST_FINALIZATION_OUTPUTS = frozenset({"model_assessment_prompts.jsonl"})
# Matched with ``fullmatch``: a name that only ends in a newline is another file (``$`` would accept it).
_POST_FINALIZATION_OUTPUT = re.compile(
    r"reports/(?:explorer\.html"
    r"|rendered-report\.(?:json|md|csv|html|sarif\.json|oscal\.json)"
    r"|(?:api-calls|permissions|proof-table|handoff)\.(?:json|md)"
    r"|ce-plus\.(?:json|md|html))"
)
# Directories whose files consumers open by name. A file at the root counts too.
_CONSUMED_DIRECTORIES = ("normalized/", "findings/", "blockers/", "reports/", "ai_safe/")


def is_post_finalization_output(relative: str) -> bool:
    """Whether ``relative`` is a named output written into a run after it was finalized."""
    return (
        relative in ("model_assessment.json", "local_answer.json")
        or relative in _LEGACY_POST_FINALIZATION_OUTPUTS
        or bool(_POST_FINALIZATION_OUTPUT.fullmatch(relative))
    )


def _folded(name: str) -> str | None:
    """The basename ``name`` as a case- and normalisation-insensitive volume may match it (``MODEL_ASSESSMENT.json``,
    a long s), or ``None`` when folding would turn it into a path (a fullwidth solidus becomes ``/``): no volume
    opens such a file as another directory's file, so it is never a generated output."""
    folded = unicodedata.normalize("NFKC", name).casefold()
    return None if "/" in folded or "\\" in folded else folded


def post_finalization_outputs(run_dir: str | Path) -> list[str]:
    """The post-finalisation outputs present in ``run_dir`` (root files and ``reports/``), as relative paths.

    They describe the evidence of the session that wrote them, so a resumed run removes them (R052). Names match
    whatever their case: on a case-insensitive volume ``MODEL_ASSESSMENT.json`` is the file a reader opens as
    ``model_assessment.json``.
    """
    root = Path(run_dir)
    found: list[str] = []
    for directory in ("", "reports"):
        try:
            entries = sorted(os.scandir(root / directory) if directory else os.scandir(root), key=lambda entry: entry.name)
        except OSError:
            continue
        for entry in entries:
            relative = f"{directory}/{entry.name}" if directory else entry.name
            folded = _folded(entry.name)
            if folded is None:
                continue
            if is_post_finalization_output(f"{directory}/{folded}" if directory else folded) and entry.is_file(
                follow_symlinks=False
            ):
                found.append(relative)
    return found


def _read_by_consumers(relative: str) -> bool:
    """Whether a consumer may open ``relative``. The folder name matches whatever its case or Unicode form: on a
    case-insensitive volume ``Normalized/extra.json`` is opened as ``normalized/extra.json``."""
    directory, separator, _ = relative.partition("/")
    return not separator or f"{unicodedata.normalize('NFKC', directory).casefold()}/" in _CONSUMED_DIRECTORIES


def is_evidence_sidecar(relative: str) -> bool:
    """Whether ``relative`` is a SQLite sidecar of the evidence index, whatever its case or Unicode form."""
    return unicodedata.normalize("NFKC", relative).casefold() in EVIDENCE_DB_SIDECARS


def _is_alias_of(root: Path, directory: str, name: str, canonical: str) -> bool:
    """Whether ``directory/name`` is, on this filesystem, the same regular file as ``directory/canonical``.

    Proved by lstat (device and inode), never by a platform guess: on a case-sensitive filesystem an
    upper-case file is not an alias of anything unless it really is a hard link to the canonical file.
    A symbolic link on either side proves nothing and is not followed.
    """
    try:
        first = os.lstat(root / directory / name)
        second = os.lstat(root / directory / canonical)
    except OSError:
        return False
    return (
        stat.S_ISREG(first.st_mode) and stat.S_ISREG(second.st_mode)
        and (first.st_dev, first.st_ino) == (second.st_dev, second.st_ino)
    )


def _is_private_temporary(directory: str, name: str, root: Path | None) -> bool:
    if directory.casefold() != "operator-inputs":
        return False
    if _PRIVATE_TEMPORARY.fullmatch(name):
        return True
    canonical = name.lower()
    return root is not None and canonical != name and bool(_PRIVATE_TEMPORARY.fullmatch(canonical)) and _is_alias_of(
        root, directory, name, canonical
    )


def is_private_operator_input(relative: str, root: str | Path | None = None) -> bool:
    """Whether ``relative`` names a private operator input or a leftover writer temporary of one.

    ``root`` lets a case-renamed temporary be recognised through the real filesystem (see ``_is_alias_of``).
    """
    parts = [part for part in relative.split("/") if part not in ("", ".")]
    normal = "/".join(parts)
    if normal in _PRIVATE_OPERATOR_INPUTS:
        return True
    return len(parts) == 2 and _is_private_temporary(parts[0], parts[1], Path(root) if root is not None else None)


def _excluded_reason(relative: str, root: Path | None = None) -> str | None:
    if relative in _PRIVATE_OPERATOR_INPUTS:
        return "redacted_operator_input"
    directory, separator, name = relative.partition("/")
    if separator and "/" not in name and _is_private_temporary(directory, name, root):
        return "redacted_operator_input"
    # A sidecar is not excluded: the index is closed before it is hashed, so one present at that moment is
    # hashed like any file, and one that appears later is an unlisted file the check refuses.
    if relative == BUNDLE_HASHES_PATH:
        return "bundle_hash_manifest"
    if relative in _APPEND_ONLY_LOGS:
        return "append_only_log"
    if Path(relative).name in _IGNORED_NAMES:
        return "os_metadata"
    return None


def _json_object(path: Path) -> Mapping[str, Any]:
    try:
        payload = json.loads(read_run_file(path.parent, path.name).decode("utf-8"))
    except (OSError, ValueError, RecursionError):
        return {}
    return payload if isinstance(payload, Mapping) else {}


def declared_contract_version(run_dir: str | Path) -> str | None:
    """The contract version ``run-manifest.json`` says the run was finalized under, or ``None``."""
    value = _json_object(Path(run_dir) / "run-manifest.json").get("schema_contract_version")
    return value if isinstance(value, str) and value else None


def listed_artifact_paths(run_dir: str | Path) -> set[str] | None:
    """The paths ``bundle-hashes.json`` lists, or ``None`` when there is no readable manifest."""
    rows = _json_object(Path(run_dir) / BUNDLE_HASHES_PATH).get("artifacts")
    if not isinstance(rows, list):
        return None
    return {str(row.get("path")) for row in rows if isinstance(row, Mapping) and isinstance(row.get("path"), str)}


def evidence_index_is_hashed(run_dir: str | Path) -> bool:
    """Whether ``bundle-hashes.json`` lists ``index/evidence.sqlite``, so no sidecar may stand beside it."""
    return EVIDENCE_DB_PATH in (listed_artifact_paths(run_dir) or ())


def evidence_sidecars(run_dir: str | Path) -> list[str]:
    """The SQLite sidecars that exist beside ``index/evidence.sqlite`` (checked by lstat, links included)."""
    root = Path(run_dir)
    found: list[str] = []
    for relative in EVIDENCE_DB_SIDECARS:
        try:
            (root / relative).lstat()
        except OSError:
            continue
        found.append(relative)
    return found


_DIGEST = re.compile(r"[0-9a-f]{64}")


def normalize_digest(value: Any) -> str:
    """A SHA-256 digest as 64 lower-case hex characters, or ``ValueError``."""
    text = str(value or "").strip().lower()
    if not _DIGEST.fullmatch(text):
        raise ValueError(f"{value!r} is not a SHA-256 digest (64 hexadecimal characters)")
    return text


def manifest_digest_problem(integrity: Mapping[str, Any], expected: Any) -> str | None:
    """Why ``integrity`` is not the manifest the caller was sent the digest of, or ``None`` when it is.

    ``expected`` is the SHA-256 of ``bundle-hashes.json`` received through a separate channel. A run whose
    manifest was deleted, or rewritten together with the artifacts, cannot match it. ``None`` for no digest.
    """
    if expected in (None, ""):
        return None
    wanted = normalize_digest(expected)
    actual = integrity.get("manifest_sha256")
    if not actual:
        return f"{BUNDLE_HASHES_PATH} is missing, so it cannot be the manifest with SHA-256 {wanted}"
    if str(actual) != wanted:
        return f"{BUNDLE_HASHES_PATH} has SHA-256 {actual}, not the expected {wanted}"
    return None


def _run_manifest_lists_hashes(run_dir: Path) -> bool:
    try:
        manifest = json.loads(read_run_file(run_dir, "run-manifest.json").decode("utf-8"))
    except (OSError, ValueError, RecursionError):
        return False
    artifacts = manifest.get("artifacts") if isinstance(manifest, Mapping) else None
    return isinstance(artifacts, list) and BUNDLE_HASHES_PATH in artifacts


def _bundle_files(run_dir: Path) -> list[str]:
    """Relative POSIX paths of every regular file below ``run_dir``; symlinks are not followed."""
    found: list[str] = []
    root = str(run_dir)
    for current, directories, names in os.walk(root, followlinks=False):
        directories.sort()
        for name in sorted(names):
            path = Path(current) / name
            if path.is_symlink() or not path.is_file():
                continue
            found.append(path.relative_to(run_dir).as_posix())
    return sorted(found)


def _bundle_symlinks(run_dir: Path) -> list[str]:
    """Relative POSIX paths of every symbolic link below ``run_dir`` (to files or directories), found by lstat."""
    found: list[str] = []
    for current, directories, names in os.walk(str(run_dir), followlinks=False):
        directories.sort()
        for name in sorted([*directories, *names]):
            path = Path(current) / name
            if name in _IGNORED_NAMES or not path.is_symlink():
                continue
            found.append(path.relative_to(run_dir).as_posix())
    return sorted(found)


def build_bundle_hash_manifest(
    run_dir: str | Path, *, run_id: str | None = None, created_utc: str | None = None
) -> dict[str, Any]:
    """The manifest payload for the files currently in ``run_dir``."""
    root = Path(run_dir)
    artifacts: list[dict[str, Any]] = []
    excluded: list[dict[str, str]] = []
    for relative in _bundle_files(root):
        reason = _excluded_reason(relative, root)
        if reason is not None:
            if reason != "bundle_hash_manifest":
                excluded.append({"path": relative, "reason": reason})
            continue
        digest, size = hash_run_file(root, relative, max_bytes=None)
        artifacts.append({"path": relative, "sha256": digest, "bytes": size})
    return {
        "schema_version": BUNDLE_HASHES_SCHEMA_VERSION,
        "algorithm": HASH_ALGORITHM,
        "run_id": run_id,
        "created_utc": created_utc,
        "artifact_count": len(artifacts),
        "artifacts": artifacts,
        "excluded": excluded,
    }


def verify_bundle_hashes(run_dir: str | Path) -> dict[str, Any]:
    """Recompute the hashes of ``run_dir`` and compare them with ``bundle-hashes.json``.

    ``status`` is ``verified`` (every listed file matches), ``mismatch`` (a listed file changed or is
    gone, a symbolic link sits in the run, an unlisted file sits at a path consumers read, or an unlisted
    SQLite sidecar sits beside the evidence index), ``invalid`` (the manifest cannot be read as a hash
    manifest, ``run-manifest.json`` lists it and it is gone, or the run was finalized under a contract that
    writes it and it is missing: ``manifest_missing`` is true and ``manifest_missing_reason`` says which) or
    ``absent`` (a bundle finalized before the manifest existed). Only ``mismatch`` and ``invalid`` say the
    bundle cannot be trusted as written; ``absent`` says it cannot be checked. ``symlinks`` names every
    link, ``unexpected`` the unlisted files that fail the check, and ``unlisted`` every file the manifest
    does not name (including named post-finalization outputs such as the explorer page).
    ``manifest_sha256`` is the digest of ``bundle-hashes.json`` whenever the file exists.
    """
    root = Path(run_dir)
    result: dict[str, Any] = {
        "status": "absent",
        "path": BUNDLE_HASHES_PATH,
        "algorithm": HASH_ALGORITHM,
        "checked_count": 0,
        "modified": [],
        "missing": [],
        "unlisted": [],
        "symlinks": [],
        "unexpected": [],
        "modified_count": 0,
        "missing_count": 0,
        "unlisted_count": 0,
        "symlink_count": 0,
        "unexpected_count": 0,
        "manifest_missing": False,
        "manifest_missing_reason": None,
    }
    symlinks = _bundle_symlinks(root)
    result["symlinks"] = symlinks[:_LIST_LIMIT]
    result["symlink_count"] = len(symlinks)
    try:
        manifest_data = read_run_file(root, BUNDLE_HASHES_PATH)
    except FileNotFoundError:
        if _run_manifest_lists_hashes(root):
            # Finalization registers the manifest in run-manifest.json before it writes it, so a
            # bundle that lists it and has none lost it after finalization: that is not "absent".
            result.update(
                status="invalid",
                manifest_missing=True,
                manifest_missing_reason="listed_in_run_manifest",
                message="run-manifest.json lists bundle-hashes.json but the file is missing.",
            )
            return result
        version = declared_contract_version(root)
        if version is not None and version >= BUNDLE_HASHES_SCHEMA_VERSION:
            # A bundle finalized under a contract that writes the manifest and has none lost it (or never had
            # it): it is missing, not "from before it existed". The version is read from the bundle itself,
            # so only a digest received separately settles a bundle that was rewritten to look older.
            result.update(
                status="invalid",
                manifest_missing=True,
                manifest_missing_reason="required_by_contract",
                message=(
                    f"bundle-hashes.json is missing: this run was finalized under contract {version}, "
                    "which writes it, so its artifacts cannot be checked."
                ),
            )
            return result
        result["message"] = "No bundle hash manifest; this bundle was finalized before one was written."
        if symlinks:
            # A link needs no manifest to be wrong: consumers would follow it out of the run.
            result.update(status="mismatch", message="The run contains symbolic links, which are never followed or trusted.")
        return result
    except OSError as exc:
        result.update(status="invalid", message=f"bundle-hashes.json cannot be read: {exc}")
        return result
    result["manifest_sha256"] = hashlib.sha256(manifest_data).hexdigest()
    try:
        payload = json.loads(manifest_data.decode("utf-8"))
        rows = payload.get("artifacts") if isinstance(payload, Mapping) else None
        if not isinstance(rows, list) or any(
            not isinstance(row, Mapping) or not isinstance(row.get("path"), str) or not isinstance(row.get("sha256"), str)
            for row in rows
        ):
            raise ValueError("artifacts is not a list of path and sha256 rows")
    except (OSError, ValueError, RecursionError) as exc:
        result.update(status="invalid", message=f"bundle-hashes.json cannot be read: {exc}")
        return result

    if any(is_private_operator_input(str(row["path"]), root) for row in rows):
        # A manifest that lists a private input carries its digest and size: it is refused before any row is
        # hashed, with a fixed message that names neither the path nor the values.
        result.update(status="invalid", message=PRIVATE_ROW_MESSAGE)
        return result

    # Finalization never writes a repeated path or a malformed digest. A file listed many times would be hashed as often.
    problem = None
    if not all(_DIGEST.fullmatch(row["sha256"]) for row in rows):
        problem = "a sha256 value is not a SHA-256 digest"
    elif len({row["path"] for row in rows}) != len(rows):
        problem = "a path is listed more than once"
    if problem:
        result.update(status="invalid", message=f"bundle-hashes.json cannot be read: {problem}")
        return result

    result["created_utc"] = payload.get("created_utc")
    result["run_id"] = payload.get("run_id")
    result["algorithm"] = payload.get("algorithm") or HASH_ALGORITHM
    if result["algorithm"] != HASH_ALGORITHM:
        result.update(status="invalid", message=f"unsupported hash algorithm {result['algorithm']!r}")
        return result

    modified: list[dict[str, str | None]] = []
    missing: list[str] = []
    listed = {str(row["path"]) for row in rows}
    files = _bundle_files(root)
    present = set(files)
    for row in rows:
        relative = str(row["path"])
        if relative not in present:
            # Gone, or another spelling of a file (``a//b``), which finalization never writes.
            missing.append(relative)
            continue
        try:
            actual, _ = hash_run_file(root, relative, max_bytes=None)
        except OSError:
            missing.append(relative)
            continue
        if actual != row["sha256"]:
            modified.append({"path": relative, "expected": row["sha256"], "actual": actual})
    unlisted = [
        relative
        for relative in files
        if relative not in listed and _excluded_reason(relative, root) is None
    ]
    unexpected = [
        relative
        for relative in unlisted
        if is_evidence_sidecar(relative) or (_read_by_consumers(relative) and not is_post_finalization_output(relative))
    ]
    result.update(
        {
            "status": "mismatch" if modified or missing or symlinks or unexpected else "verified",
            "checked_count": len(rows),
            "modified": modified[:_LIST_LIMIT],
            "missing": missing[:_LIST_LIMIT],
            "unlisted": unlisted[:_LIST_LIMIT],
            "unexpected": unexpected[:_LIST_LIMIT],
            "modified_count": len(modified),
            "missing_count": len(missing),
            "unlisted_count": len(unlisted),
            "unexpected_count": len(unexpected),
        }
    )
    return result


def integrity_failed(integrity: Mapping[str, Any] | None) -> bool:
    """Whether a ``verify_bundle_hashes`` result says the bundle differs from what was finalized."""
    return isinstance(integrity, Mapping) and integrity.get("status") in {"mismatch", "invalid"}
