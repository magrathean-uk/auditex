from __future__ import annotations

import hashlib
import json
import os
import plistlib
import re
import sqlite3
import subprocess
import sys
import tempfile
import threading
from collections.abc import Callable, Iterator, Mapping
from contextlib import ExitStack, closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote

from .bundle_integrity import evidence_index_is_hashed, evidence_sidecars
from .guarded_io import (
    _DIR_FLAGS,
    _FILE_FLAGS,
    OutputStorageError,
    _safe_directory,
    current_context,
    guard_session,
    guarded_operation,
    open_private_output,
    output_refusal,
)
from .perf_runtime import sqlite_bulk_pragmas
from .run_files import MAX_RUN_FILE_BYTES, UnsafeRunFileError, open_run_file
from .tenant_identity import IDENTITY_FIELDS, decode_identity_metadata

_SCHEMA = (
    "DROP TABLE IF EXISTS run_meta",
    "DROP TABLE IF EXISTS section_stats",
    "DROP TABLE IF EXISTS normalized_records",
    "CREATE TABLE run_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
    "CREATE TABLE section_stats (section_name TEXT PRIMARY KEY, item_count INTEGER NOT NULL, source_path TEXT NOT NULL)",
    """
    CREATE TABLE normalized_records (
        run_id TEXT NOT NULL,
        tenant_name TEXT NOT NULL,
        section_name TEXT NOT NULL,
        record_index INTEGER NOT NULL,
        record_key TEXT NOT NULL,
        display_name TEXT NOT NULL,
        source_name TEXT NOT NULL,
        collector TEXT NOT NULL,
        severity TEXT NOT NULL,
        record_json TEXT NOT NULL,
        source_path TEXT NOT NULL,
        PRIMARY KEY (section_name, record_index)
    )
    """,
)
_INDEXES = (
    "CREATE INDEX idx_normalized_records_key ON normalized_records(record_key)",
    "CREATE INDEX idx_normalized_records_collector ON normalized_records(collector)",
    "CREATE INDEX idx_normalized_records_section ON normalized_records(section_name)",
)


@dataclass(frozen=True)
class _FreshIndexProof:
    state: tuple[int, int, int, int, int]
    digest: str
    tables: frozenset[str]
    metadata: dict[str, str]


def _read_json(path: Path, fallback: Any) -> Any:
    try:
        from .run_files import read_run_file
        return json.loads(read_run_file(path.parent, path.name).decode("utf-8"))
    except UnsafeRunFileError:
        raise
    except (OSError, ValueError, RecursionError):
        return fallback


def _scalar(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (str, int, float, bool)):
        return str(value)
    return json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)


def _relative(path: Path, root: Path) -> str:
    try:
        return str(path.relative_to(root))
    except ValueError:
        return str(path)


def _record_key(record: Mapping[str, Any], section_name: str, index: int) -> str:
    for key in ("key", "id", "display_name", "name", "collector", "surface"):
        value = record.get(key)
        if value is not None and str(value).strip():
            return f"{section_name}:{value}" if key != "key" else str(value)
    return f"{section_name}:{index}"


def _normalized_payloads(run_path: Path) -> Iterator[tuple[str, Path, list[dict[str, Any]]]]:
    """Each normalized section in name order, read when it is asked for, so that one is in memory at a time."""
    normalized_dir = run_path / "normalized"
    if not normalized_dir.is_dir():
        return
    for path in sorted(normalized_dir.glob("*.json"), key=lambda item: item.name):
        payload = _read_json(path, {})
        if isinstance(payload, Mapping):
            section_name = str(payload.get("kind") or path.stem)
            records = payload.get("records")
            clean_records = [dict(item) for item in records if isinstance(item, Mapping)] if isinstance(records, list) else []
            yield section_name, path, clean_records
            del records, clean_records
        del payload


def _create_schema(conn: sqlite3.Connection) -> None:
    for statement in _SCHEMA:
        conn.execute(statement)


def _create_indexes(conn: sqlite3.Connection) -> None:
    for statement in _INDEXES:
        conn.execute(statement)


def _insert_meta(conn: sqlite3.Connection, run_path: Path, manifest: Mapping[str, Any], summary: Mapping[str, Any]) -> None:
    rows = {"summary": _scalar(summary)}
    rows.update({str(key): _scalar(value) for key, value in manifest.items()})
    rows["run_dir"] = run_path.name
    conn.executemany("INSERT INTO run_meta (key, value) VALUES (?, ?)", sorted(rows.items()))


def _insert_records(
    conn: sqlite3.Connection,
    run_path: Path,
    section_name: str,
    source_path: Path,
    records: list[dict[str, Any]],
    *,
    run_id: str,
    tenant_name: str,
) -> None:
    relative_source = _relative(source_path, run_path)
    conn.execute(
        "INSERT INTO section_stats (section_name, item_count, source_path) VALUES (?, ?, ?)",
        (section_name, len(records), relative_source),
    )
    insert_rows = (
        (
            run_id,
            tenant_name,
            section_name,
            index,
            _record_key(record, section_name, index),
            _scalar((record.get("name") or record.get("id"))
                    if section_name == "power_platform_environment_objects"
                    else (record.get("display_name") or record.get("name"))),
            _scalar(record.get("source_name")),
            _scalar(record.get("collector")),
            _scalar(record.get("severity")),
            json.dumps(record, sort_keys=True, ensure_ascii=False, default=str),
            relative_source,
        )
        for index, record in enumerate(records)
    )
    conn.executemany(
        """
        INSERT INTO normalized_records (
            run_id, tenant_name, section_name, record_index, record_key,
            display_name, source_name, collector, severity, record_json, source_path
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        insert_rows,
    )


_BUILD_DIRECTORY = re.compile(r"\.auditex-index-build-[0-9a-f]{24}")
_BUILD_FILES = frozenset({"evidence.sqlite", "evidence.sqlite-wal", "evidence.sqlite-shm", "evidence.sqlite-journal"})


def _clear_build_directory(directory_fd: int, context) -> None:
    """Remove the files of an index build, once every entry is known to be one."""
    entries = os.listdir(directory_fd)
    for entry in entries:
        if entry not in _BUILD_FILES:
            raise UnsafeRunFileError("evidence index")
        descriptor = os.open(entry, _FILE_FLAGS, dir_fd=directory_fd)
        try:
            context._check_file(os.fstat(descriptor), "evidence index", None)
        finally:
            os.close(descriptor)
    for entry in entries:
        os.unlink(entry, dir_fd=directory_fd)


def _remove_abandoned_builds(parent_fd: int, context) -> None:
    """Remove the build folders that killed processes left beside the index; a folder that holds anything else stays."""
    for name in os.listdir(parent_fd):
        if not _BUILD_DIRECTORY.fullmatch(name):
            continue
        try:
            directory_fd = os.open(name, _DIR_FLAGS, dir_fd=parent_fd)
            try:
                if not _safe_directory(os.fstat(directory_fd)):
                    continue
                _clear_build_directory(directory_fd, context)
            finally:
                os.close(directory_fd)
            os.rmdir(name, dir_fd=parent_fd)
        except OSError:
            continue


@contextmanager
def _private_index_build_directory(parent: Path, context):
    """Create a private temporary directory relative to the admitted index parent."""
    parent_fd = context._directory(parent)
    directory_fd = None
    created = False
    name = ".auditex-index-build-" + os.urandom(12).hex()
    try:
        if not _safe_directory(os.fstat(parent_fd)):
            raise UnsafeRunFileError("evidence index")
        _remove_abandoned_builds(parent_fd, context)
        os.mkdir(name, 0o700, dir_fd=parent_fd)
        created = True
        directory_fd = os.open(name, _DIR_FLAGS, dir_fd=parent_fd)
        if not _safe_directory(os.fstat(directory_fd)):
            raise UnsafeRunFileError("evidence index")
        yield directory_fd, parent / name
    finally:
        cleanup_failed = False
        try:
            if directory_fd is not None:
                _clear_build_directory(directory_fd, context)
            if created:
                os.rmdir(name, dir_fd=parent_fd)
        except OSError:
            cleanup_failed = True
        finally:
            if directory_fd is not None:
                os.close(directory_fd)
            os.close(parent_fd)
        if cleanup_failed:
            raise UnsafeRunFileError("evidence index") from None


@guarded_operation
def build_run_evidence_index(
    run_dir: str | Path, db_path: str | Path | None = None, *, _proof_out: list[_FreshIndexProof] | None = None,
) -> Path:
    run_path = Path(run_dir)
    if os.path.lexists(run_path / "run-manifest.json") or os.path.lexists(run_path / "operator-inputs"):
        current_context().bind_run(run_path)
    target = Path(db_path) if db_path is not None else run_path / "index" / "evidence.sqlite"
    manifest, summary = _run_documents(run_path)

    def fill(conn: sqlite3.Connection) -> None:
        # Construct a fresh database so tables from an older, newer or foreign
        # index cannot survive the rebuild.
        _create_schema(conn)
        _insert_meta(conn, run_path, manifest, summary)
        run_id = _scalar(manifest.get("run_id"))
        tenant_name = _scalar(manifest.get("tenant_name"))
        for section_name, path, records in _normalized_payloads(run_path):
            _insert_records(conn, run_path, section_name, path, records, run_id=run_id, tenant_name=tenant_name)
            del records
        _create_indexes(conn)

    return _publish_index(target, fill, _proof_out=_proof_out)


@guarded_operation
def refresh_run_index_metadata(run_dir: str | Path, proof: _FreshIndexProof) -> Path:
    """Replace the ``run_meta`` rows of the index this process built, without reading the normalized sections again.

    ``proof`` identifies that index: a file that changed since is refused, never copied into the final run.
    """
    run_path = Path(run_dir)
    if os.path.lexists(run_path / "run-manifest.json"):
        current_context().bind_run(run_path)
    manifest, summary = _run_documents(run_path)

    def fill(conn: sqlite3.Connection) -> None:
        conn.execute("DELETE FROM run_meta")
        _insert_meta(conn, run_path, manifest, summary)

    return _publish_index(run_path / "index" / "evidence.sqlite", fill, start=(run_path, proof))


def _run_documents(run_path: Path) -> tuple[Mapping[str, Any], Mapping[str, Any]]:
    manifest = _read_json(run_path / "run-manifest.json", {})
    summary = _read_json(run_path / "summary.json", {})
    return manifest if isinstance(manifest, Mapping) else {}, summary if isinstance(summary, Mapping) else {}


def _seed_build(run_path: Path, proof: _FreshIndexProof, destination: int) -> None:
    """Copy the published index into a new build, and refuse it unless it is byte for byte the proved one."""
    from .private_io import _write_all

    digest = hashlib.sha256()
    with open_run_file(run_path, "index/evidence.sqlite", max_bytes=None) as descriptor:
        while data := os.read(descriptor, 1024 * 1024):
            _write_all(destination, data)
            digest.update(data)
    if digest.hexdigest() != proof.digest:
        raise UnsafeRunFileError("evidence index", reason="changed")


def _build_refusal(error: BaseException) -> UnsafeRunFileError:
    """The refusal for a failed build; SQLite reports a full disk with a code of its own and no ``errno``."""
    code = (getattr(error, "sqlite_errorcode", None) or 0) & 0xFF
    if code == sqlite3.SQLITE_FULL:
        return OutputStorageError("evidence index", "no_space")
    if code == sqlite3.SQLITE_IOERR:
        return OutputStorageError("evidence index", "io")
    return output_refusal(error, "evidence index")


def _publish_index(
    target: Path, fill: Callable[[sqlite3.Connection], None], *,
    start: tuple[Path, _FreshIndexProof] | None = None, _proof_out: list[_FreshIndexProof] | None = None,
) -> Path:
    """Run ``fill`` on a private build, empty or a copy of the index ``start`` names, and publish the result."""
    from .guarded_io import guard_session, open_private_output, remove_guarded_output
    from .private_io import _write_all, make_private_dirs
    make_private_dirs(target.parent)

    # SQLite writes inside a private directory on the run's own volume. Publish
    # the completed database through an admitted destination descriptor.
    refusal = None
    try:
        with guard_session() as context, _private_index_build_directory(target.parent, context) as (directory_fd, directory):
            snapshot = directory / "evidence.sqlite"
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
            descriptor = os.open("evidence.sqlite", flags, 0o600, dir_fd=directory_fd)
            try:
                if start is not None:
                    _seed_build(*start, descriptor)
            finally:
                os.close(descriptor)
            with closing(sqlite3.connect(snapshot)) as conn:
                for pragma in sqlite_bulk_pragmas():
                    result = conn.execute(pragma)
                    if pragma == "PRAGMA journal_mode=WAL" and result.fetchone()[0].lower() != "wal":
                        raise UnsafeRunFileError("evidence index")
                fill(conn)
                conn.commit()
                checkpoint = conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
                if checkpoint != (0, 0, 0):
                    raise UnsafeRunFileError("evidence index")
                if _proof_out is not None:
                    tables = frozenset(row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'"))
                    metadata = dict(conn.execute("SELECT key, value FROM run_meta"))
            try:
                wal = os.open("evidence.sqlite-wal", _FILE_FLAGS, dir_fd=directory_fd)
            except FileNotFoundError:
                pass
            else:
                try:
                    context._check_file(os.fstat(wal), "evidence index", None)
                    if os.fstat(wal).st_size:
                        raise UnsafeRunFileError("evidence index")
                finally:
                    os.close(wal)
            source = os.open("evidence.sqlite", _FILE_FLAGS, dir_fd=directory_fd)
            try:
                context._check_file(os.fstat(source), "evidence index", None)
                with open_private_output(target, field="index", context=context, append=True) as destination:
                    for suffix in ("-wal", "-shm", "-journal"):
                        remove_guarded_output(target.with_name(target.name + suffix))
                    os.ftruncate(destination, 0)
                    digest = hashlib.sha256()
                    while data := os.read(source, 1024 * 1024):
                        _write_all(destination, data)
                        digest.update(data)
                    if _proof_out is not None:
                        proof = _FreshIndexProof(_file_state(os.fstat(destination)), digest.hexdigest(), tables, metadata)
            finally:
                os.close(source)
    except (OSError, sqlite3.DatabaseError, ValueError) as error:
        refusal = _build_refusal(error)
    if refusal is not None:
        raise refusal from None

    if _proof_out is not None:
        _proof_out.append(proof)

    return target


def _verify_fresh_index(run_dir: Path, proof: _FreshIndexProof) -> None:
    """Validate the bytes just published by this process without reopening SQLite."""
    relative = "index/evidence.sqlite"
    with open_run_file(run_dir, relative, max_bytes=None) as descriptor:
        if _file_state(os.fstat(descriptor)) != proof.state:
            raise UnsafeRunFileError("evidence index") from None
        digest = hashlib.sha256()
        while data := os.read(descriptor, 1024 * 1024):
            digest.update(data)
        if _file_state(os.fstat(descriptor)) != proof.state or digest.hexdigest() != proof.digest:
            raise UnsafeRunFileError("evidence index") from None
    for suffix in ("-wal", "-shm", "-journal"):
        try:
            with open_run_file(run_dir, relative + suffix, max_bytes=None):
                raise UnsafeRunFileError("evidence index") from None
        except FileNotFoundError:
            pass


def _read_only_uri(db_path: str | Path, *, immutable: bool) -> str:
    return f"file:{quote(str(Path(db_path).absolute()), safe='/')}?mode=ro" + ("&immutable=1" if immutable else "")


_READ_STEPS = 10_000
_READ_CALLS = 2_000


def _bound_index_reads(conn: sqlite3.Connection) -> None:
    calls = 0

    def exhausted() -> bool:
        nonlocal calls
        calls += 1
        return calls > _READ_CALLS

    conn.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, MAX_RUN_FILE_BYTES)
    conn.set_progress_handler(exhausted, _READ_STEPS)


def open_index_read_only(db_path: str | Path, *, immutable: bool = True) -> sqlite3.Connection:
    """Open an evidence index without being able to change it.

    ``immutable`` (the default) makes SQLite read the main file as it is: it takes no lock, writes nothing,
    never creates ``-wal`` or ``-shm`` (so an index on read-only media opens) and ignores a ``-wal`` file
    that sits beside it. A plain connection to a WAL-mode index replays such a file over the main file and,
    when it closes, may checkpoint it into the main file. Guarded bundle readers always use immutable
    mode and never replay an unverified sidecar, including for legacy indexes.

    What the connection may read is bounded, because the index comes with the run folder and another party can
    have written it: a query stops after a fixed amount of work, and a value no manifest could hold is refused.
    """
    conn = sqlite3.connect(_read_only_uri(db_path, immutable=immutable), uri=True)
    _bound_index_reads(conn)
    return conn


_MAX_INDEX_ROWS = 10_000


def _index_rows(conn: sqlite3.Connection, table: str, columns: tuple[str, ...], query: str,
                parameters: tuple[str, ...] = ()) -> list[tuple]:
    """The rows of ``query``, which reads ``table``; ``UntrustedIndexError`` unless that is a plain stored table."""
    stored = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ? AND rootpage > 0", (table,)
    ).fetchall()
    # The last field of ``table_xinfo`` is not 0 for a hidden or a generated column.
    described = {row[1]: row[6] for row in conn.execute(f"PRAGMA table_xinfo({table})").fetchmany(100)} if stored else {}
    if len(stored) != 1 or not described.keys() >= set(columns) or any(described.values()):
        raise UntrustedIndexError(f"{table} is not a plain table")
    rows = conn.execute(query, parameters).fetchmany(_MAX_INDEX_ROWS + 1)
    if len(rows) > _MAX_INDEX_ROWS:
        raise UntrustedIndexError(f"{table} has too many rows")
    return rows


_RUN_META_KEYS = ("run_id", "tenant_name", "created_utc", "overall_status", "auditor_profile", *IDENTITY_FIELDS)


def read_run_meta(conn: sqlite3.Connection) -> dict[str, Any]:
    """The run's identity and status rows of ``run_meta``; the large rows (the summary, the coverage) stay unread."""
    marks = ", ".join("?" * len(_RUN_META_KEYS))
    return dict(_index_rows(conn, "run_meta", ("key", "value"),
                            f"SELECT key, value FROM run_meta WHERE key IN ({marks})", _RUN_META_KEYS))


class _MissingIndex(Exception):
    pass


_IN_PLACE_NOTICE = b"INFO: Evidence index read in place, without a temporary copy."
_NOTICE_LOCK = threading.Lock()
_OWNED_RUNS: set[tuple[int, int]] = set()
_NOTED_RUNS: set[tuple[int, int]] = set()


class UntrustedIndexError(sqlite3.DatabaseError):
    """An unhashed index has uncheckpointed sidecar data, so its main file is not authoritative."""


def _run_key(run_dir: str | Path) -> tuple[int, int] | None:
    try:
        info = os.stat(run_dir)
    except OSError:
        return None
    return info.st_dev, info.st_ino


def register_run_log(run_dir: str | Path) -> None:
    """Record that this process is producing ``run_dir``, so it may log one in-place notice for it."""
    key = _run_key(run_dir)
    if key is None:
        return
    with _NOTICE_LOCK:
        _OWNED_RUNS.add(key)
        _NOTED_RUNS.discard(key)


def _note_in_place(root: Path) -> None:
    """Append the constant notice once for a run this process produces; never touch any other bundle.

    Only the producer's existing, admitted log is appended to: it is never created, truncated or re-moded,
    and a missing, unwritable or unsafe log gets no line without failing the admitted read.
    """
    key = _run_key(root)
    with _NOTICE_LOCK:
        if key is None or key not in _OWNED_RUNS or key in _NOTED_RUNS:
            return
        _NOTED_RUNS.add(key)
    try:
        from .private_io import _write_all
        with guard_session() as context:
            with open_private_output(root / "audit-debug.log", field="output", context=context, append=True,
                                     existing_only=True) as descriptor:
                _write_all(descriptor, _IN_PLACE_NOTICE + b"\n")
    except OSError:
        # A read must succeed even if the log cannot accept a line.
        pass


@contextmanager
def open_private_run_index(run_dir: str | Path, *, hashed: bool, record_notice: bool = True, copy: bool = True):
    """Inspect a protected copy of the admitted index, or the admitted index in place, always immutably.

    ``copy=False`` reads in place even where a protected copy could be made, for a read of a few small rows.
    Explicit read-only validation disables the producer notice without consuming it. The switch never changes admission.

    Sidecars are admitted but never copied or replayed. A hashed index is authoritative as hashed (the hash
    check reports any sidecar). An unhashed index with a non-empty ``-wal`` or ``-journal`` is untrusted.
    """
    root = Path(run_dir)
    relative = "index/evidence.sqlite"
    suffixes = ("", "-wal", "-shm", "-journal")
    failed = False
    missing = False
    untrusted = False
    with ExitStack() as stack:
        main_state = None
        main_descriptor = -1
        try:
            sources: dict[str, tuple[int, tuple[int, int, int, int, int]]] = {}
            absent: list[str] = []
            for suffix in suffixes:
                try:
                    descriptor = stack.enter_context(open_run_file(root, relative + suffix, max_bytes=None))
                except FileNotFoundError:
                    if not suffix:
                        raise _MissingIndex  # noqa: B904 - keeps the existing implicit exception context; explicit chaining would change __cause__
                    absent.append(suffix)
                    continue
                sources[suffix] = (descriptor, _file_state(os.fstat(descriptor)))
            if not hashed and any(sources[suffix][1][2] > 0 for suffix in ("-wal", "-journal") if suffix in sources):
                untrusted = True
            else:
                main_descriptor, main_state = sources[""]
                proved = False
                try:
                    temporary_root = Path(os.environ.get("TMPDIR") or tempfile.gettempdir()).resolve()
                    if copy and not temporary_root.is_relative_to(root.resolve().parent):
                        proved = _safe_directory(os.stat(temporary_root)) and _encrypted_internal_storage(temporary_root)
                except (OSError, RuntimeError, ValueError):
                    proved = False
                copied = None
                if proved:
                    try:
                        temporary = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="auditex-index-", dir=temporary_root)))
                        os.chmod(temporary, 0o700)
                        if _safe_directory(os.stat(temporary)) and _encrypted_internal_storage(temporary):
                            copied = temporary / "evidence.sqlite"
                            _copy_index_descriptor(main_descriptor, copied)
                    except OSError:
                        copied = None
                for suffix, (descriptor, before) in sources.items():
                    if _file_state(os.fstat(descriptor)) != before:
                        raise UnsafeRunFileError("evidence index")
                    if copied is None:
                        with open_run_file(root, relative + suffix, max_bytes=None) as current:
                            if _file_state(os.fstat(current)) != before:
                                raise UnsafeRunFileError("evidence index")
                for suffix in absent:
                    try:
                        with open_run_file(root, relative + suffix, max_bytes=None):
                            raise UnsafeRunFileError("evidence index")
                    except FileNotFoundError:
                        pass
                target = root / relative if copied is None else copied
                try:
                    connection = open_index_read_only(target, immutable=True)
                except UnsafeRunFileError:
                    raise
                except (sqlite3.Error, OSError):
                    untrusted = True
                else:
                    conn = stack.enter_context(closing(connection))
                    if copied is None:
                        with open_run_file(root, relative, max_bytes=None) as current:
                            original_info = os.fstat(main_descriptor)
                            current_info = os.fstat(current)
                            if (current_info.st_dev, current_info.st_ino) != (original_info.st_dev, original_info.st_ino):
                                raise UnsafeRunFileError("evidence index")
                        if record_notice:
                            _note_in_place(root)
        except _MissingIndex:
            missing = True
        except (OSError, RuntimeError, ValueError):
            failed = True
        if missing:
            raise FileNotFoundError("Evidence index is absent.") from None
        if failed:
            raise UnsafeRunFileError("evidence index") from None
        if untrusted:
            # SQLite may fail before yielding a connection. A changed admitted source still refuses;
            # only an unchanged source may enter ordinary invalid-index compatibility handling.
            if main_state is not None and _descriptor_changed(main_descriptor, main_state):
                raise UnsafeRunFileError("evidence index", reason="changed") from None
            raise UntrustedIndexError("evidence index is not authoritative") from None
        # The admitted source descriptor stays open on both routes and is rechecked at completion however
        # the consumer ends: a source rewritten during the read is refused even when the consumer's query
        # then fails, so a torn read never falls back as ordinary corruption. An unchanged source keeps
        # the consumer's own exception; interpreter exits (KeyboardInterrupt, GeneratorExit) pass unchanged.
        try:
            yield conn
        except Exception:
            if _descriptor_changed(main_descriptor, main_state):
                raise UnsafeRunFileError("evidence index", reason="changed") from None
            raise
        if _descriptor_changed(main_descriptor, main_state):
            raise UnsafeRunFileError("evidence index", reason="changed") from None


def _descriptor_changed(descriptor: int, state: tuple[int, int, int, int, int] | None) -> bool:
    try:
        return _file_state(os.fstat(descriptor)) != state
    except OSError:
        return True


def _file_state(info: os.stat_result) -> tuple[int, int, int, int, int]:
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _copy_index_descriptor(descriptor: int, destination: Path) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    output = os.open(destination, flags, 0o600)
    try:
        os.fchmod(output, 0o600)
        while data := os.read(descriptor, 1024 * 1024):
            view = memoryview(data)
            while view:
                count = os.write(output, view)
                if count <= 0:
                    raise OSError("short write")
                view = view[count:]
    finally:
        os.close(output)


# Whether each device is encrypted internal storage. The proof starts two processes, so it is made once per device.
_STORAGE_PROOFS: dict[int, bool] = {}


def _encrypted_internal_storage(path: Path) -> bool:
    """Prove the temporary directory is on an encrypted internal macOS data volume."""
    if sys.platform != "darwin":
        return False
    data_volume = Path("/System/Volumes/Data")
    try:
        device = os.stat(path).st_dev
        if device != os.stat(data_volume).st_dev:
            return False
    except OSError:
        return False
    if device in _STORAGE_PROOFS:
        return _STORAGE_PROOFS[device]
    proved = False
    try:
        info = plistlib.loads(subprocess.run(
            ["/usr/sbin/diskutil", "info", "-plist", str(data_volume)], check=True,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5,
        ).stdout)
        volume_id = info.get("DeviceIdentifier")
        if info.get("Internal") is True and isinstance(volume_id, str):
            apfs = plistlib.loads(subprocess.run(
                ["/usr/sbin/diskutil", "apfs", "list", "-plist"], check=True,
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5,
            ).stdout)
            proved = any(volume.get("DeviceIdentifier") == volume_id and volume.get("Encryption") is True
                         for container in apfs.get("Containers", []) for volume in container.get("Volumes", []))
    except (OSError, ValueError, TypeError, subprocess.SubprocessError):
        pass
    _STORAGE_PROOFS[device] = proved
    return proved


def load_run_index_summary(run_dir: str | Path) -> dict[str, Any]:
    """The run metadata held in ``index/evidence.sqlite``, or ``{}`` when it cannot be trusted or read.

    The index is read in place and immutably, never copied: only a few small rows are needed. When ``bundle-hashes.json`` lists the
    index, a sidecar beside it makes this return ``{}``: the sidecar is not
    covered by the hash, so whatever it holds was not part of the run as finalized, and callers fall back to
    the manifest. An unhashed legacy index with a non-empty WAL or journal is untrusted on every host;
    callers fall back to independently available bundle metadata. Neither route replays sidecars.
    """
    sidecars = evidence_sidecars(run_dir)
    if sidecars and evidence_index_is_hashed(run_dir):
        return {}

    columns = ("section_name", "item_count", "source_path")
    try:
        with open_private_run_index(run_dir, hashed=False, copy=False) as conn:
            meta = read_run_meta(conn)
            stats = [
                {"name": row[0], "item_count": row[1], "source_path": row[2]}
                for row in _index_rows(conn, "section_stats", columns,
                                       "SELECT section_name, item_count, source_path FROM section_stats ORDER BY section_name")
            ]
    except UnsafeRunFileError:
        raise
    except (OSError, sqlite3.DatabaseError, UnicodeDecodeError):
        # UnicodeDecodeError: a corrupted schema makes SQLite's error text non-UTF-8, which CPython fails to decode
        # instead of raising DatabaseError (M18-T03d).
        return {}
    if not all(type(row["item_count"]) is int for row in stats):
        # The schema says INTEGER NOT NULL, so NULL, text or a real here means a tampered index (M18-T03e).
        return {}

    return {
        "run_id": meta.get("run_id"),
        "tenant_name": meta.get("tenant_name"),
        "tenant_id": meta.get("tenant_id"),
        **decode_identity_metadata(meta),
        "created_utc": meta.get("created_utc"),
        "overall_status": meta.get("overall_status"),
        "auditor_profile": meta.get("auditor_profile"),
        "section_stats": stats,
        "item_count": sum(int(row["item_count"]) for row in stats),
    }
