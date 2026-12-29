from __future__ import annotations

import json
import logging
import os
import re
import secrets
import stat
import time
import unicodedata
from contextlib import contextmanager, suppress
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .api_inventory import (
    API_INVENTORY_ARTIFACT,
    INTERRUPTED_LINE_EVENT,
    read_audit_events,
    with_observed_ledger,
)
from .assurance import (
    build_assurance_summary,
    build_coverage_gap_summary,
    build_provider_scorecard,
    build_surface_coverage_map,
)
from .collection_gaps import latest_coverage
from .data_minimisation import minimise_user_text
from .evidence_db import register_run_log
from .federation_evidence import FEDERATION_KEY, sanitise_federation_section
from .findings import apply_coverage_gaps_to_report_pack
from .guarded_io import (
    RunFolderLock,
    UnsafeRunFileError,
    lock_run_folder,
    output_refusal,
    settle_operator_pairs,
)
from .partner_domains import (
    BUNDLE_PATH as PARTNER_DOMAINS_PATH,
)
from .partner_domains import (
    KEY_PATH as PARTNER_DOMAINS_KEY_PATH,
)
from .partner_domains import (
    PartnerDomains,
    PartnerDomainsError,
)
from .private_io import make_private_dirs, write_private_bytes, write_private_text
from .sensitive_users import (
    BUNDLE_PATH as SENSITIVE_USERS_PATH,
)
from .sensitive_users import (
    KEY_PATH as SENSITIVE_USERS_KEY_PATH,
)
from .sensitive_users import (
    SensitiveUsers,
    SensitiveUsersError,
)
from .tenant_identity import IDENTITY_FIELDS, canonical_tenant_uuid
from .text_validity import lone_surrogate_note
from .text_validity import valid_text as _valid_text

LOG = logging.getLogger("azure_tenant_audit.output")
RUN_MANIFEST_SCHEMA_VERSION = "2026-04-21"
SUMMARY_SCHEMA_VERSION = "2026-04-21"


# The items a collector had finished when its session was stopped: ``checkpoints/<collector>-progress.jsonl``.
_PROGRESS_SUFFIX = "-progress.jsonl"
BUNDLE_DIR_MODE = 0o700
BUNDLE_FILE_MODE = 0o600


def validate_bundle_name(value: str | None, label: str) -> str | None:
    """Refuse a tenant or run name that could place a bundle outside its output directory.

    A name becomes part of the run directory, so path separators, ``..``, NUL and control characters
    are rejected. ``None`` (no name given) passes.
    """
    if value is None:
        return None
    text = str(value)
    if "/" in text or "\\" in text or ".." in text or any(ord(character) < 32 or ord(character) == 127 for character in text):
        raise ValueError(f"{label} {text!r} must not contain a path separator, '..' or a control character")
    return text


def _now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _instant(value: Any) -> datetime | None:
    """A recorded time (ISO 8601, or the compact form of old manifests) as an aware UTC datetime, or ``None``."""
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        try:
            parsed = datetime.strptime(value.strip(), "%Y%m%d_%H%M%S")
        except ValueError:
            return None
    try:
        return parsed.astimezone(UTC) if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    except OverflowError:
        return None


@contextmanager
def _open_private(path: Path, mode: str = "w"):
    """Open a bundle file for text writing, created 0600 whatever the umask, and tighten one that already exists."""
    from .guarded_io import guard_session, open_private_output
    with guard_session() as context, open_private_output(path, field="output", context=context, append="a" in mode) as fd:
        with os.fdopen(os.dup(fd), mode, encoding="utf-8") as handle:
            yield handle


def harden_bundle(run_dir: Path) -> None:
    """Restrict admitted bundle files without following links or changing a private alias."""
    from .guarded_io import (
        UnsafeRunFileError,
        _safe_directory,
        guard_session,
        open_guarded_file,
    )

    root = Path(run_dir)
    with guard_session() as context:
        if os.path.lexists(root / "run-manifest.json"):
            context.bind_run(root)
        for current, directories, files in os.walk(root, followlinks=False):
            current_path = Path(current)
            if current_path == root / "operator-inputs" or root / "operator-inputs" in current_path.parents:
                directories[:] = []
                continue
            for name in (".", *directories):
                target = current_path if name == "." else current_path / name
                if target.is_symlink():
                    continue
                descriptor = context._directory(target)
                try:
                    if not _safe_directory(os.fstat(descriptor)):
                        raise UnsafeRunFileError("output-dir")
                    if stat.S_IMODE(os.fstat(descriptor).st_mode) != BUNDLE_DIR_MODE:
                        os.fchmod(descriptor, BUNDLE_DIR_MODE)
                finally:
                    os.close(descriptor)
            for name in files:
                target = current_path / name
                if target.is_symlink():
                    continue
                with open_guarded_file(target, field="output", context=context) as descriptor:
                    if stat.S_IMODE(os.fstat(descriptor).st_mode) != BUNDLE_FILE_MODE:
                        os.fchmod(descriptor, BUNDLE_FILE_MODE)
                        context._pinned.pop(context._absolute(target), None)


def _interrupted_line(path: Path) -> tuple[bytes, str] | None:
    """The whole lines of ``path`` and the unfinished last line that an interrupted append left, if there is one.

    The next row would otherwise be joined to it, and both would be unreadable. A last row that only lacks its line
    break is whole: it gets the line break and stays.
    """
    from .guarded_io import read_guarded_bytes

    try:
        data = read_guarded_bytes(path, field="output")
    except FileNotFoundError:
        return None
    if not data or data.endswith(b"\n"):
        return None
    kept = data.rfind(b"\n") + 1
    try:
        whole = isinstance(json.loads(data[kept:]), dict)
    except (ValueError, RecursionError):
        whole = False
    if whole:
        with _open_private(path, "a") as handle:
            handle.write("\n")
        return None
    return data[:kept], data[kept:].decode("utf-8", errors="replace")


class AuditLogger:
    """Persistent event logger for a run."""

    _command_events = frozenset({"command.started", "command.completed", "command.failed"})

    def __init__(self, run_dir: Path, listener: Any = None, on_replaced: Any = None) -> None:
        self.jsonl_path = run_dir / "audit-log.jsonl"
        self.command_log_path = run_dir / "audit-command-log.jsonl"
        self.debug_path = run_dir / "audit-debug.log"
        self.listener = listener
        # Called with how many lone UTF-16 surrogates an event's text had replaced (the writer's run count).
        self.on_replaced = on_replaced
        interrupted = _interrupted_line(self.jsonl_path)
        if interrupted is not None:
            # The log and the event that holds its line are replaced in one step. A stop or a full disk leaves the
            # unfinished line where it was, so it can never be lost without a trace.
            kept, text = interrupted
            _, line = self._event_line(*self._interrupted_event(self.jsonl_path.name, text))
            write_private_bytes(self.jsonl_path, kept + line.encode("utf-8") + b"\n")
        for path in (self.jsonl_path, self.command_log_path, self.debug_path):
            with _open_private(path, "a"):
                pass
        register_run_log(run_dir)
        self._end_debug_line()
        self.set_aside_interrupted_line(self.command_log_path, self.command_log_path.name)

    @staticmethod
    def _interrupted_event(name: str, text: str) -> tuple[str, str, dict[str, Any]]:
        return (INTERRUPTED_LINE_EVENT, "An unfinished last line of an earlier session was moved here",
                {"file": name, "text": text})

    def _end_debug_line(self) -> None:
        """End an unfinished line of the debug log, which is plain text: it stays where it is."""
        from .guarded_io import read_guarded_bytes

        data = read_guarded_bytes(self.debug_path, field="output")
        if data and not data.endswith(b"\n"):
            with _open_private(self.debug_path, "a") as handle:
                handle.write("\n")

    def set_aside_interrupted_line(self, path: Path, name: str) -> None:
        """Move the unfinished last line of ``path`` into the audit log: it is cut only after the event is written."""
        from .guarded_io import guard_session, open_private_output

        interrupted = _interrupted_line(path)
        if interrupted is None:
            return
        kept, text = interrupted
        self.log(*self._interrupted_event(name, text))
        with guard_session() as context, open_private_output(path, field="output", context=context, append=True) as fd:
            os.ftruncate(fd, len(kept))

    def _event_line(self, event: str, message: str, details: dict[str, Any] | None) -> tuple[dict[str, Any], str]:
        payload = {
            "ts_utc": _now_iso(),
            "event": event,
            "message": message,
            "details": details or {},
        }
        # Event text can carry tenant text (a Graph error message, an exception): a lone surrogate becomes U+FFFD so
        # the UTF-8 log line can be written, and the count joins the run's data-quality note.
        payload, replaced = _valid_text(payload)
        # A detail that is not JSON (an exception object) is written as its str(), which can carry one too.
        line, more = _valid_text(json.dumps(payload, default=str, ensure_ascii=False))
        if replaced + more and self.on_replaced is not None:
            self.on_replaced(replaced + more)
        return payload, line

    def log(self, event: str, message: str, details: dict[str, Any] | None = None) -> None:
        payload, line = self._event_line(event, message, details)
        with _open_private(self.jsonl_path, "a") as handle:
            handle.write(line + "\n")
        if event in self._command_events:
            with _open_private(self.command_log_path, "a") as handle:
                handle.write(line + "\n")
        with _open_private(self.debug_path, "a") as handle:
            debug = f"[{payload['ts_utc']}] {payload['event']}: {payload['message']} {payload['details']}\n"
            handle.write(_valid_text(debug)[0])
        LOG.debug("%s: %s", payload["event"], payload["message"])
        if self.listener is not None:
            try:
                self.listener(payload)
            except Exception:  # noqa: BLE001
                LOG.exception("Failed to dispatch audit event listener.")


# Manifest keys that describe one session (a replay source, the waiver file, sampling limits, a probe, the operator's
# preset, preflight and throttle choices, and the result of validation): a resumed run does not inherit them (R051).
SESSION_SCOPED_MANIFEST_KEYS = frozenset(
    {
        "collector_preset",
        "preflight_path",
        "throttle_mode",
        "replay_source",
        "as_of",
        "fixture_provenance",
        "waiver_path",
        "top_limit",
        "sample_truncated",
        "truncated_sections",
        "probe_mode",
        "probe_surface",
        "contract_status",
        "contract_issue_count",
    }
)


class RunTenantError(UnsafeRunFileError):
    """A run folder that was read from another tenant than the one this session names, or from an unknown one."""

    def __init__(self, *, recorded: bool, mixed: bool = False) -> None:
        super().__init__("run", reason="tenant")
        self.recorded = recorded
        self.mixed = mixed

    def __str__(self) -> str:
        if self.mixed:
            return "Refusing run: the run folder holds sessions of more than one tenant. Start a new run."
        if self.recorded:
            return ("Refusing run: the run folder was started with another --tenant-id. "
                    "Continue it with the same --tenant-id, or start a new run.")
        return "Refusing run: the run folder does not record which tenant it was read from. Start a new run."


class ResumeRefusedError(UnsafeRunFileError):
    """A run folder that cannot be resumed (an offline replay's folder).

    An ``UnsafeRunFileError``, so the CLI guard prints this fixed, path-free refusal and exits 2.
    """

    def __init__(self) -> None:
        super().__init__("resume-from", reason="offline_replay")

    def __str__(self) -> str:
        return "Refusing resume-from: the folder is an offline replay, which cannot be resumed as a live run. Start a new run."


class RunOutputExistsError(UnsafeRunFileError):
    """A new offline run collided with a directory or another entry."""

    def __init__(self) -> None:
        super().__init__("output-dir", reason="exists")

    def __str__(self) -> str:
        return "Run output already exists. Choose a different --run-name or --out."


# Set by the MCP command runner to a private file of its own: each writer appends the run folder it made (absolute,
# NUL-terminated), so a caller learns its run from the command itself, never from a listing of a shared folder.
RUN_DIR_RECORD_ENV = "AUDITEX_RUN_DIR_RECORD"


def record_run_dir(run_dir: Path) -> None:
    """Append ``run_dir`` to the file ``RUN_DIR_RECORD_ENV`` names, if set. The file must already exist and not be a
    symbolic link; nothing is created, and a failure to record never stops the run."""
    target = os.environ.get(RUN_DIR_RECORD_ENV)
    if not target:
        return
    try:
        fd = os.open(target, os.O_WRONLY | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return
    try:
        os.write(fd, os.fsencode(os.path.abspath(run_dir)) + b"\0")
    except OSError:
        pass
    finally:
        os.close(fd)


class AuditWriter:
    # A class default as well, so a writer made without __init__ (a test double) can still count.
    lone_surrogates_replaced = 0
    lone_surrogates_escaped = 0
    tenant_id: str | None = None
    _run_lock: RunFolderLock | None = None
    # When each collector's evidence was read, in a resumed run (see ``finalize.seal_run_findings``).
    collected_at: dict[str, str] | None = None

    def __init__(
        self,
        base_dir: Path,
        tenant_name: str,
        run_name: str | None = None,
        *,
        run_dir: Path | None = None,
        event_listener: Any = None,
        require_new_run: bool = False,
        tenant_id: str | None = None,
    ):
        self.base_dir = base_dir
        # The tenant ID this run is read with, kept in the checkpoint so that a resume can compare it.
        self.tenant_id = tenant_id
        ts = time.strftime("%Y%m%d_%H%M%S", time.gmtime())
        created_utc = _now_iso()
        if run_dir is None:
            tenant_name = validate_bundle_name(tenant_name, "tenant name") or ""
            run_name = validate_bundle_name(run_name, "run name")
            self.run_id = run_name or f"run_{ts}"
            self.run_dir = base_dir / f"{tenant_name}-{self.run_id}"
        else:
            self.run_dir = run_dir
            normalized = run_dir.name
            prefix = f"{tenant_name}-"
            if normalized.startswith(prefix):
                self.run_id = normalized[len(prefix) :] if len(normalized) > len(prefix) else f"run_{ts}"
            else:
                self.run_id = normalized
        make_private_dirs(self.run_dir.parent, mode=0o755)
        if require_new_run:
            self._reserve_run_dir()
        self._mkdir_private(self.run_dir)
        record_run_dir(self.run_dir)

        self.raw_dir = self.run_dir / "raw"
        self._mkdir_private(self.raw_dir)
        self.chunks_dir = self.run_dir / "chunks"
        self._mkdir_private(self.chunks_dir)
        self.index_dir = self.run_dir / "index"
        self._mkdir_private(self.index_dir)
        self.logs_dir = self.run_dir / "logs"
        self._mkdir_private(self.logs_dir)
        self.blockers_dir = self.run_dir / "blockers"
        self._mkdir_private(self.blockers_dir)
        self.normalized_dir = self.run_dir / "normalized"
        self._mkdir_private(self.normalized_dir)
        self.ai_safe_dir = self.run_dir / "ai_safe"
        self._mkdir_private(self.ai_safe_dir)
        self.findings_dir = self.run_dir / "findings"
        self._mkdir_private(self.findings_dir)
        self.reports_dir = self.run_dir / "reports"
        self._mkdir_private(self.reports_dir)
        self.checkpoints_dir = self.run_dir / "checkpoints"
        self._mkdir_private(self.checkpoints_dir)
        self.checkpoint_state_path = self.checkpoints_dir / "checkpoint-state.json"
        self._run_lock = lock_run_folder(self.checkpoints_dir)
        # Before the first guarded read, which refuses a run whose private lists do not fit its manifest.
        settle_operator_pairs(self.run_dir)
        existing_manifest_path = self.run_dir / "run-manifest.json"
        existing_manifest = self._safe_load_json(existing_manifest_path)
        if run_dir is not None and isinstance(existing_manifest, dict):
            if existing_manifest.get("mode") == "offline" or existing_manifest.get("replay_source"):
                # R051: only a live session resumes a folder, and an offline replay's folder would label the live
                # evidence as replayed with no tenant contact (its audit log keeps the replay's run.started).
                raise ResumeRefusedError()
        # A manifest routes both checkpoint readers through the same bounded run-file guard. An interrupted run
        # without one retains the separate raw read used for tenant attribution and legacy checkpoint metadata.
        has_manifest = os.path.lexists(existing_manifest_path)
        checkpoint = None
        if tenant_id is not None:
            if has_manifest:
                checkpoint = self._read_checkpoint_payload()
            elif os.path.lexists(self.checkpoint_state_path):
                checkpoint = self._safe_load_json(self.checkpoint_state_path)
            self._refuse_other_tenant(existing_manifest, checkpoint, resuming=run_dir is not None)
        if run_dir is not None and isinstance(existing_manifest, dict):
            # R114: a resumed run keeps the identity its manifest recorded, whatever the folder is called now or the
            # tenant name this session was given, so the manifest, summary and checkpoints name one run.
            recorded_run_id = existing_manifest.get("run_id")
            if isinstance(recorded_run_id, str) and recorded_run_id.strip():
                self.run_id = recorded_run_id
            recorded_tenant = existing_manifest.get("tenant_name")
            if isinstance(recorded_tenant, str) and recorded_tenant.strip():
                tenant_name = recorded_tenant
            self._remove_post_finalization_outputs()
        admitted_checkpoint = checkpoint if has_manifest and tenant_id is not None else self._read_checkpoint_payload()
        self._checkpoint_state: dict[str, dict[str, Any]] = self._normalize_checkpoint_payload(admitted_checkpoint)
        self._progress_kept: set[str] = set()
        self._progress_started = [
            min(row["ts_utc"] for row in rows.values()) for path in self._progress_paths()
            if (rows := self.load_collector_progress(path.name.removesuffix(_PROGRESS_SUFFIX)))
        ]
        resumed = run_dir is not None and (
            isinstance(existing_manifest, dict) or bool(self._checkpoint_state["collectors"] or self._progress_started))
        if resumed:
            created_utc = self._recorded_creation(existing_manifest) or created_utc
        self.coverage_index_path = self.index_dir / "coverage.jsonl"
        self.summary: dict[str, Any] = {"schema_version": SUMMARY_SCHEMA_VERSION, "tenant_name": tenant_name, "run_id": self.run_id, "collectors": []}
        self.coverage: list[dict[str, Any]] = []
        # Lone UTF-16 surrogates replaced in tenant text this run (a resumed run carries the earlier sessions' count).
        self.lone_surrogates_replaced = 0
        # How many of them were written as a visible escape (``<U+D800>``) rather than U+FFFD.
        self.lone_surrogates_escaped = 0
        if has_manifest:
            checkpoint = admitted_checkpoint
        else:
            if tenant_id is None and os.path.lexists(self.checkpoint_state_path):
                checkpoint = self._safe_load_json(self.checkpoint_state_path)
            if isinstance(checkpoint, dict):
                self._checkpoint_state = self._normalize_checkpoint_payload(checkpoint)
        self._seed_existing_run_artifacts(resuming=run_dir is not None, checkpoint=checkpoint)
        self.audit = AuditLogger(self.run_dir, listener=event_listener, on_replaced=self._count_replaced)
        self._manifest = {
            "schema_version": RUN_MANIFEST_SCHEMA_VERSION,
            "tenant_name": tenant_name,
            "run_id": self.run_id,
            "created_utc": created_utc,
            "collectors": [],
            "artifacts": [
                "raw/",
                "chunks/",
                "index/",
                "blockers/",
                "normalized/",
                "ai_safe/",
                "findings/",
                "reports/",
                "checkpoints/",
                "checkpoints/checkpoint-state.json",
                "audit-log.jsonl",
                "audit-command-log.jsonl",
                "audit-debug.log",
            ],
        }
        if resumed:
            self._manifest["resumed_utc"] = _now_iso()
        if isinstance(existing_manifest, dict):
            for key, value in existing_manifest.items():
                if key in {"created_utc", "resumed_utc", "run_dir", "run_id", "audit_log_path", "audit_command_log_path", "debug_log_path", "collectors"}:
                    continue
                if key in SESSION_SCOPED_MANIFEST_KEYS:
                    # R051: these describe the session that wrote them; this session records its own or none.
                    continue
                self._manifest[key] = value
            if existing_manifest.get("tenant_name"):
                self._manifest["tenant_name"] = existing_manifest["tenant_name"]
        self.audit.set_aside_interrupted_line(self.coverage_index_path, "index/coverage.jsonl")
        if not self._run_lock.supported:
            self.audit.log("run_lock.unavailable", "The storage does not support locking: nothing stops a second "
                           "Auditex process from writing this run at the same time.")
        if tenant_id is not None:
            # Before the first read, so that an interrupted run names its tenant even when it has no manifest.
            self._write_checkpoint_state(self._checkpoint_payload())

    def _refuse_other_tenant(self, manifest: Any, checkpoint: Any, *, resuming: bool) -> None:
        """Refuse a run folder that already holds the evidence of another tenant than the one this session names."""
        checkpoint = checkpoint if isinstance(checkpoint, dict) else {}
        requested = _tenant_label(self.tenant_id)
        sessions = [
            event["details"]
            for event in read_audit_events(self.run_dir / "audit-log.jsonl")
            if event.get("event") == "run.started" and isinstance(event.get("details"), dict)
        ]
        # An earlier version let another tenant continue a folder, so the manifest alone does not say whose evidence it
        # holds. A session that was started with a domain name is known by the directory ID in its token.
        directories = {
            canonical_tenant_uuid(value)
            for value in (
                manifest.get("tenant_id") if isinstance(manifest, dict) else None,
                checkpoint.get("tenant_id"),
                *(value for details in sessions for value in (details.get("tenant_id"), _token_tenant(details))),
            )
        } - {None}
        if len(directories) > 1:
            raise RunTenantError(recorded=True, mixed=True)
        if canonical_tenant_uuid(self.tenant_id) and directories - {canonical_tenant_uuid(self.tenant_id)}:
            raise RunTenantError(recorded=True)
        if isinstance(manifest, dict) and requested in {_tenant_label(manifest.get("tenant_id"))} - {None}:
            return  # the tenant's own directory ID, whatever name the first session gave it
        recorded = {_tenant_label(checkpoint.get("tenant_id"))} - {None}
        if not recorded:
            # A folder from before the checkpoint named the tenant: every live session logged it when it started.
            recorded = {_tenant_label(details.get("tenant_id")) for details in sessions} - {None}
        if recorded and recorded != {requested}:
            raise RunTenantError(recorded=True)
        if not recorded and resuming and self._normalize_checkpoint_payload(checkpoint)["collectors"]:
            raise RunTenantError(recorded=False)

    def _recorded_creation(self, manifest: Any) -> str | None:
        """When a resumed run was created: its evidence is that old, whatever day it is resumed on.

        The earliest of the manifest's date, the collector checkpoints and the kept items of a collector counts. An
        interrupted run may have no manifest, and an earlier version wrote the date of the resume into it.
        """
        recorded = manifest.get("created_utc") if isinstance(manifest, dict) else None
        stamps = [recorded, *self._progress_started, *(state.get(key) for state in self._checkpoint_state["collectors"].values()
                              for key in ("ts_utc", "collected_at"))]
        dated = [(time, stamp) for stamp in stamps if (time := _instant(stamp)) is not None]
        if dated:
            return min(dated, key=lambda item: item[0])[1]
        return recorded if isinstance(recorded, str) and recorded.strip() else None

    def release_run_lock(self) -> None:
        """Let another process write this run: call it once the bundle is sealed."""
        if self._run_lock is not None:
            self._run_lock.release()

    def _remove_post_finalization_outputs(self) -> None:
        """Remove the answers, previews and reports written after an earlier session was finalised (R052).

        They were built from that session's evidence; a resumed run changes the evidence, so keeping them would let
        ``auditex explain``, report previews and the MCP local answer show the incomplete first session's verdicts.
        """
        from .bundle_integrity import post_finalization_outputs
        from .guarded_io import remove_guarded_output

        for relative in post_finalization_outputs(self.run_dir):
            remove_guarded_output(self.run_dir / relative)

    def _reserve_run_dir(self) -> None:
        """Claim the output name before writing logs, checkpoints or evidence."""
        from .guarded_io import _safe_directory, guard_session

        with guard_session() as context:
            try:
                parent, name = context._parent(self.run_dir)
                try:
                    if not _safe_directory(os.fstat(parent)):
                        raise UnsafeRunFileError("output-dir")
                    os.mkdir(name, BUNDLE_DIR_MODE, dir_fd=parent)
                finally:
                    os.close(parent)
            except FileExistsError:
                raise RunOutputExistsError() from None
            except OSError as error:
                raise output_refusal(error, "output-dir") from None

    def _mkdir_private(self, path: Path) -> None:
        """Create and tighten owned run directories through admitted, no-follow descriptors."""
        from .guarded_io import UnsafeRunFileError, _safe_directory, guard_session

        make_private_dirs(path)
        failed = False
        try:
            with guard_session() as context:
                descriptor = context._directory(path)
                try:
                    info = os.fstat(descriptor)
                    if not _safe_directory(info):
                        raise UnsafeRunFileError("output-dir")
                    if stat.S_IMODE(info.st_mode) != BUNDLE_DIR_MODE:
                        os.fchmod(descriptor, BUNDLE_DIR_MODE)
                finally:
                    os.close(descriptor)
        except (OSError, ValueError, TypeError):
            failed = True
        if failed:
            raise UnsafeRunFileError("output-dir") from None

    def harden(self) -> None:
        """Restrict the whole bundle to 0700 directories and 0600 files (see harden_bundle)."""
        harden_bundle(self.run_dir)

    def _safe_load_json(self, path: Path) -> Any:
        from .run_files import UnsafeRunFileError, read_run_file
        try:
            if os.path.lexists(self.run_dir / "run-manifest.json"):
                data = read_run_file(self.run_dir, path.relative_to(self.run_dir))
            else:
                from .guarded_io import read_guarded_bytes
                data = read_guarded_bytes(path, field="run-file")
            return json.loads(data.decode("utf-8"))
        except UnsafeRunFileError:
            raise
        except (OSError, ValueError, RecursionError):
            return None

    def valid_text(self, value: Any, *, escape: bool = False) -> Any:
        """Tenant text entering the bundle, with each lone UTF-16 surrogate replaced by U+FFFD and counted.

        The one point where collector payloads, the offline sample and the raw, chunk and export records become valid
        text, so normalisation, the evidence index and the value rules never see a lone surrogate; the count is the
        run's data-quality note in ``summary.json``. ``escape`` writes each one as its visible escape ``<U+D800>``
        instead, so raw values that differ only in their lone surrogates stay distinct (the Google Workspace runs).
        """
        value, replaced = _valid_text(value, escape=escape)
        self._count_replaced(replaced)
        if escape:
            self.lone_surrogates_escaped += replaced
        return value

    def _count_replaced(self, replaced: int) -> None:
        self.lone_surrogates_replaced += replaced

    def _write_text_atomic(self, path: Path, content: str) -> None:
        self._mkdir_private(path.parent)
        # Backstop: text that reached a file write without passing an entry point (a coverage error, metadata, a
        # report line) never writes a lone surrogate either, and its replacements are counted. Text an entry point
        # already repaired holds no surrogate, so it is never counted twice.
        write_private_text(path, self.valid_text(content))

    def _write_json_atomic(self, path: Path, payload: Any) -> None:
        self._write_text_atomic(path, json.dumps(self.valid_text(payload), indent=2))

    def _seed_existing_run_artifacts(self, *, resuming: bool, checkpoint: Any) -> None:
        existing_summary = self._safe_load_json(self.run_dir / "summary.json")
        if isinstance(existing_summary, dict):
            for key in ("schema_version", "tenant_name", "run_id", "overall_status", "duration_seconds"):
                if existing_summary.get(key) is not None:
                    self.summary[key] = existing_summary[key]
            replaced = existing_summary.get("lone_surrogates_replaced")
            if type(replaced) is int and replaced > 0:
                self.lone_surrogates_replaced = replaced
            existing_collectors = existing_summary.get("collectors")
            if isinstance(existing_collectors, list):
                self.summary["collectors"] = [item for item in existing_collectors if isinstance(item, dict)]

        existing_coverage = self._safe_load_json(self.run_dir / "coverage.json")
        rows = [item for item in existing_coverage if isinstance(item, dict)] if isinstance(existing_coverage, list) else []
        # ``coverage.json`` is written when a run is finalized; the rows of a session that was interrupted are only in
        # the index, which every read appends to. The newest observation of an endpoint wins.
        rows.extend(self._indexed_coverage())
        # Rows an earlier version wrote can still hold a lone surrogate; this version's rows are already clean.
        self.coverage = self.valid_text(latest_coverage(rows))

        if isinstance(checkpoint, dict):
            # Both counts are running totals for the whole run, so the larger is the latest; adding them would
            # count the same text twice.
            replaced = checkpoint.get("lone_surrogates_replaced")
            if type(replaced) is int and replaced > self.lone_surrogates_replaced:
                self.lone_surrogates_replaced = replaced
            recorded_dir = checkpoint.get("run_dir")
            if resuming and isinstance(recorded_dir, str) and recorded_dir != self.run_dir.name:
                # Every collector may be carried forward, leaving no later checkpoint write before sealing.
                self._write_json_atomic(self.checkpoint_state_path, {**checkpoint, "run_dir": self.run_dir.name})

    def _indexed_coverage(self) -> list[dict[str, Any]]:
        """Coverage rows from ``index/coverage.jsonl`` (one JSON object per line); an unreadable line is skipped."""
        try:
            from .run_files import UnsafeRunFileError, read_run_file
            lines = read_run_file(self.run_dir, self.coverage_index_path.relative_to(self.run_dir)).decode("utf-8").splitlines()
        except UnsafeRunFileError:
            raise
        except OSError:
            return []
        rows: list[dict[str, Any]] = []
        for line in lines:
            try:
                row = json.loads(line)
            except (ValueError, RecursionError):
                continue
            if isinstance(row, dict):
                rows.append(row)
        return rows

    @staticmethod
    def _normalize_checkpoint_payload(payload: Any) -> dict[str, dict[str, Any]]:
        if not isinstance(payload, dict):
            return {"collectors": {}, "operations": {}}

        raw_collectors = payload.get("collectors")
        raw_operations = payload.get("operations")
        collectors: dict[str, dict[str, Any]] = {}
        operations: dict[str, dict[str, Any]] = {}

        if isinstance(raw_collectors, dict):
            for key, value in raw_collectors.items():
                if isinstance(value, dict):
                    collectors[str(key)] = value

        if isinstance(raw_operations, dict):
            for collector_name, collector_ops in raw_operations.items():
                if not isinstance(collector_ops, dict):
                    continue
                normalized_ops: dict[str, Any] = {}
                for op_name, op_state in collector_ops.items():
                    if isinstance(op_state, dict):
                        normalized_ops[str(op_name)] = op_state
                if normalized_ops:
                    operations[str(collector_name)] = normalized_ops

        # Backward compatibility for older payloads that only store collector rows at root.
        if not collectors and not operations and all(
            isinstance(key, str) and isinstance(value, dict) and "status" in value for key, value in payload.items()
        ):
            collectors = {
                str(key): value
                for key, value in payload.items()
                if isinstance(value, dict) and "status" in value
            }

        return {"collectors": collectors, "operations": operations}

    def _record_artifact(self, target: Path) -> None:
        """Record paths only, including private artefacts; never read, hash or size them here."""
        relative = target.relative_to(self.run_dir).as_posix()
        if relative not in self._manifest["artifacts"]:
            self._manifest["artifacts"].append(relative)

    def record_artifact(self, target: Path) -> None:
        self._record_artifact(target)

    def write_sensitive_users(self, supplied: SensitiveUsers) -> Any:
        """Write the private pair and manifest entry; return their ``SensitiveUsersBinding`` (or ``None``).

        The binding is the count and HMAC of the manifest entry this call wrote, computed once from the writer's own
        key and the captured tuple in memory: no file is reread and the raw key never leaves the writer. ``None``
        when nothing was supplied or the tuple is not the parser's canonical form, so no summary can be bound.
        """
        entry = self._write_operator_pair("sensitive-users", supplied.addresses, supplied)
        return _sensitive_users_binding(supplied, entry)

    def write_partner_domains(self, supplied: PartnerDomains) -> None:
        self._write_operator_pair("partner-domains", supplied.domains, supplied)

    def _write_operator_pair(
        self, stem: str, entries: tuple[str, ...], supplied: SensitiveUsers | PartnerDomains,
    ) -> dict[str, object]:
        """Publish an operator pair and register its identities before rename; return the manifest entry written.

        The manifest and the pair must name each other, or no guarded read opens the run again. So everything that
        needs disk space is written first, under temporary names; then the pair and the manifest are swapped by
        renames. The old pair, or an empty file where there was none, keeps a temporary name until the manifest is in
        place: ``settle_operator_pairs`` finishes or undoes the swap by it, here after a failure and at the next resume
        after a killed process.
        """
        from .guarded_io import _safe_directory, _sync_directory, guard_session
        from .private_io import _write_all, _write_private

        private_paths = ((SENSITIVE_USERS_PATH, SENSITIVE_USERS_KEY_PATH) if stem == "sensitive-users"
                         else (PARTNER_DOMAINS_PATH, PARTNER_DOMAINS_KEY_PATH))
        private_dir = self.run_dir / "operator-inputs"
        failed = False
        keep_ignore = False
        key = b""
        entry: dict[str, object] = {}
        with guard_session() as context:
            descriptor = None
            temporaries: list[str] = []
            prepared: list[tuple[str, str, int]] = []
            existing: dict[str, tuple[int, int]] = {}
            manifest_path = self.run_dir / "run-manifest.json"

            def swap_pair() -> None:
                """Set the old pair aside and rename the prepared one into place; no step here needs disk space."""
                for name in (stem + ".txt", stem + ".key"):
                    if name in existing:
                        os.rename(name, "." + name + "." + os.urandom(12).hex() + ".tmp",
                                  src_dir_fd=descriptor, dst_dir_fd=descriptor)
                for temporary, name, _ in prepared:
                    os.replace(temporary, name, src_dir_fd=descriptor, dst_dir_fd=descriptor)
                    temporaries.remove(temporary)
                if descriptor is not None:
                    _sync_directory(descriptor)

            try:
                with context._lock:
                    root_key = context._absolute(self.run_dir)
                    manifest_exists = os.path.lexists(manifest_path)
                    if not manifest_exists and entries:
                        # Establish an empty run before publishing its private
                        # pair, then replace this manifest under the same lock.
                        # The guarded write refuses a pre-existing unmarked pair.
                        write_private_text(manifest_path, json.dumps(self._manifest, indent=2))
                        manifest_exists = True
                    if manifest_exists:
                        context.bind_run(self.run_dir)
                    if entries:
                        make_private_dirs(private_dir)
                    try:
                        descriptor = context._directory(private_dir)
                    except FileNotFoundError:
                        if entries:
                            raise
                    if descriptor is not None:
                        if not _safe_directory(os.fstat(descriptor)):
                            raise OSError("unsafe private directory")
                        for name in (stem + ".key", stem + ".txt", ".gitignore"):
                            try:
                                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                                             | getattr(os, "O_CLOEXEC", 0), dir_fd=descriptor)
                            except FileNotFoundError:
                                continue
                            try:
                                info = os.fstat(fd)
                                context._check_file(info, "private input", None, private_verifier=True)
                                if name != ".gitignore" and (info.st_dev, info.st_ino) not in context._identities:
                                    raise OSError("unregistered private destination")
                                existing[name] = (info.st_dev, info.st_ino)
                            finally:
                                os.close(fd)
                        if entries:
                            registry = context._private_keys if stem == "sensitive-users" else context._partner_private_keys
                            key = registry.get(root_key) or secrets.token_bytes(32)
                            values = {".gitignore": b"*\n", stem + ".key": key,
                                      stem + ".txt": ("\n".join(entries) + "\n").encode("utf-8")}
                            for name, data in values.items():
                                temporary = "." + name + "." + os.urandom(12).hex() + ".tmp"
                                fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                                             | getattr(os, "O_CLOEXEC", 0),
                                             BUNDLE_FILE_MODE, dir_fd=descriptor)
                                temporaries.append(temporary)
                                try:
                                    os.fchmod(fd, BUNDLE_FILE_MODE)
                                    _write_all(fd, data)
                                    os.fsync(fd)
                                finally:
                                    os.close(fd)
                                pinned = os.open(temporary, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                                                 | getattr(os, "O_CLOEXEC", 0), dir_fd=descriptor)
                                context._fds.append(pinned)
                                info = os.fstat(pinned)
                                context._check_file(info, "private input", None, private_verifier=True)
                                prepared.append((temporary, name, pinned))
                            for _, name, pinned in prepared:
                                if name != ".gitignore":
                                    info = os.fstat(pinned)
                                    context._identities.add((info.st_dev, info.st_ino))
                            if stem + ".txt" not in existing:
                                os.close(os.open("." + stem + ".txt." + os.urandom(12).hex() + ".tmp",
                                                 os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                                 BUNDLE_FILE_MODE, dir_fd=descriptor))
                            _sync_directory(descriptor)
                        else:
                            keep_ignore = any(name not in {".gitignore", stem + ".txt", stem + ".key"}
                                              for name in os.listdir(descriptor))
                    if entries:
                        for relative in (*private_paths, "operator-inputs/.gitignore"):
                            self._record_artifact(self.run_dir / relative)
                    else:
                        removed = private_paths if keep_ignore else (*private_paths, "operator-inputs/.gitignore")
                        for relative in removed:
                            self._manifest["artifacts"] = [item for item in self._manifest["artifacts"] if item != relative]
                    entry = supplied.manifest(key)
                    self._manifest["operator_inputs"] = {
                        **self._manifest.get("operator_inputs", {}), stem.replace("-", "_"): entry,
                    }
                    redacted = [item for item in self._manifest.get("redacted_artifacts", []) if item not in private_paths]
                    self._manifest["redacted_artifacts"] = redacted + (list(private_paths) if entries else [])
                    if manifest_exists:
                        content = json.dumps(self._manifest, indent=2).encode("utf-8")

                        def write_then_swap(fd: int) -> None:
                            _write_all(fd, content)
                            os.fsync(fd)
                            swap_pair()

                        _write_private(manifest_path, write_then_swap)
                        if descriptor is not None:
                            # The manifest has to be on the disk before the old pair goes.
                            root = context._directory(self.run_dir)
                            try:
                                _sync_directory(root)
                            finally:
                                os.close(root)
                    else:
                        swap_pair()
                    if not entries and not keep_ignore and ".gitignore" in existing:
                        os.unlink(".gitignore", dir_fd=descriptor)
            except (OSError, ValueError, TypeError):
                failed = True
            finally:
                if descriptor is not None:
                    # What cannot be settled now (a failing disk) is settled when the run is resumed.
                    with suppress(OSError):
                        settle_operator_pairs(self.run_dir)
                    for temporary in temporaries:
                        if temporary.startswith("..gitignore."):
                            with suppress(OSError):
                                os.unlink(temporary, dir_fd=descriptor)
                    os.close(descriptor)
        if failed:
            error = SensitiveUsersError if stem == "sensitive-users" else PartnerDomainsError
            raise error(f"Unable to write the private {stem} bundle artefact.") from None
        return entry

    def artifact_paths(self) -> list[str]:
        return list(self._manifest.get("artifacts", []))

    def _read_checkpoint_payload(self) -> Any:
        from .run_files import UnsafeRunFileError, read_run_file
        try:
            return json.loads(read_run_file(self.run_dir, self.checkpoint_state_path.relative_to(self.run_dir)).decode("utf-8"))
        except UnsafeRunFileError:
            raise
        except (OSError, ValueError, RecursionError):
            return None

    def load_checkpoint_state(self) -> dict[str, dict[str, Any]]:
        return self._checkpoint_state

    def load_collector_checkpoint_state(self) -> dict[str, dict[str, Any]]:
        return dict(self._checkpoint_state.get("collectors", {}))

    def load_operation_checkpoint_state(self) -> dict[str, dict[str, Any]]:
        return dict(self._checkpoint_state.get("operations", {}))

    def _progress_paths(self, collector: str = "*") -> list[Path]:
        return sorted(self.checkpoints_dir.glob(f"{collector}{_PROGRESS_SUFFIX}"))

    def load_collector_progress(self, collector: str) -> dict[str, dict[str, Any]]:
        """The items an interrupted session of ``collector`` finished: ``{key: row}``, the newest row of a key.

        A line that was cut off when the session stopped is no JSON object, so its item is read again.
        """
        from .run_files import read_run_file

        path = self.checkpoints_dir / f"{collector}{_PROGRESS_SUFFIX}"
        try:
            data = read_run_file(self.run_dir, path.relative_to(self.run_dir), max_bytes=None)
        except FileNotFoundError:
            return {}
        stored: dict[str, dict[str, Any]] = {}
        for line in data.splitlines():
            try:
                row = json.loads(line)
            except (ValueError, RecursionError):
                continue
            if (isinstance(row, dict) and isinstance(row.get("key"), str) and _instant(row.get("ts_utc")) is not None
                    and isinstance(row.get("result"), dict)):
                stored[row["key"]] = row
        return stored

    def append_collector_progress(self, collector: str, key: str, basis: str, result: dict[str, Any]) -> None:
        """Store one finished item of ``collector`` in the run folder at once."""
        row = {"key": key, "basis": basis, "ts_utc": _now_iso(), "result": minimise_user_text(result)}
        with _open_private(self.checkpoints_dir / f"{collector}{_PROGRESS_SUFFIX}", "a") as handle:
            # The line break comes first, so that a line an earlier session did not finish never swallows this one.
            handle.write("\n" + json.dumps(row, default=str))

    def keep_collector_progress(self, collector: str) -> None:
        """Leave the stored items of ``collector`` in the finished run: it ended partial without using them all."""
        self._progress_kept.add(collector)

    def clear_collector_progress(self, collector: str = "*") -> None:
        """Remove the stored items of ``collector``, or of every collector except those to keep."""
        from .guarded_io import remove_guarded_output

        for path in self._progress_paths(collector):
            if collector != "*" or path.name.removesuffix(_PROGRESS_SUFFIX) not in self._progress_kept:
                remove_guarded_output(path)

    def write_export_checkpoint(
        self,
        collector_name: str,
        operation: str,
        status: str,
        item_count: int,
        message: str,
        error: str | None = None,
        error_class: str | None = None,
        extra: dict[str, Any] | None = None,
    ) -> Path:
        state = self.load_checkpoint_state()
        collectors = state.setdefault("collectors", {})
        operations = state.setdefault("operations", {})
        operations.setdefault(str(collector_name), {})
        operations[str(collector_name)][str(operation)] = {
            "status": status,
            "item_count": item_count,
            "message": message,
            "error": error,
            "error_class": error_class,
            "ts_utc": _now_iso(),
        }
        if extra:
            operations[str(collector_name)][str(operation)].update(extra)
        self._checkpoint_state = {
            "collectors": collectors,
            "operations": operations,
        }
        return self._write_checkpoint_state(self._checkpoint_payload())

    def _checkpoint_payload(self) -> dict[str, Any]:
        return {
            "run_dir": self.run_dir.name,
            "run_id": self.run_id,
            **({"tenant_id": self.tenant_id} if self.tenant_id is not None else {}),
            "collectors": self._checkpoint_state["collectors"],
            "operations": self._checkpoint_state["operations"],
        }

    def write_checkpoint(self, collector_name: str, payload: dict[str, Any]) -> Path:
        state = self.load_checkpoint_state()
        collectors = state.setdefault("collectors", {})
        operations = state.setdefault("operations", {})
        collectors[str(collector_name)] = {
            "status": payload.get("status"),
            "item_count": payload.get("item_count"),
            "message": payload.get("message"),
            "error": payload.get("error"),
            "error_class": payload.get("error_class"),
            "ts_utc": _now_iso(),
        }
        if "since" in payload or "until" in payload:
            # The time window the collector was read over: a resumed run under another window re-runs a windowed one.
            collectors[str(collector_name)].update(since=payload.get("since"), until=payload.get("until"))
        if payload.get("collected_at"):
            # Part of its evidence was kept from an earlier session, so it is older than this checkpoint.
            collectors[str(collector_name)]["collected_at"] = payload["collected_at"]
        self._checkpoint_state = {"collectors": collectors, "operations": operations}
        return self._write_checkpoint_state(self._checkpoint_payload())

    def _write_checkpoint_state(self, checkpoint_payload: dict[str, Any]) -> Path:
        # The running replacement count goes with the checkpoint, so a session interrupted before summary.json
        # still hands it to the next one. It is set after this payload's own text is repaired, so it includes it.
        payload = self.valid_text(checkpoint_payload)
        payload["lone_surrogates_replaced"] = self.lone_surrogates_replaced
        path = self.checkpoint_state_path
        self._write_json_atomic(path, payload)
        self._record_artifact(path)
        self._manifest["checkpoint_state_path"] = str(path.relative_to(self.run_dir))
        return path

    def write_json_artifact(self, relative_path: str, payload: Any) -> Path:
        if relative_path == API_INVENTORY_ARTIFACT and isinstance(payload, dict):
            # The ledger is derived from this run's audit log here, the one place every inventory is written,
            # so "read-only" and "no content read" are observed facts and not the caller's declaration. A
            # ledger the caller supplied is replaced, never trusted.
            payload = with_observed_ledger(payload, read_audit_events(self.audit.jsonl_path))
        target = self.run_dir / relative_path
        self._mkdir_private(target.parent)
        self._write_json_atomic(target, payload)
        self._record_artifact(target)
        return target

    def write_raw(self, name: str, payload: dict[str, Any]) -> Path:
        if name == "domains_hybrid" and FEDERATION_KEY in payload:
            payload = {**payload, FEDERATION_KEY: sanitise_federation_section(payload[FEDERATION_KEY])}
        target = self.raw_dir / f"{name}.json"
        self._mkdir_private(target.parent)
        self._write_json_atomic(target, minimise_user_text(self.valid_text(payload)))
        self._record_artifact(target)
        return target

    def write_chunk_records(
        self,
        collector: str,
        name: str,
        page_number: int,
        records: list[dict[str, Any]],
        metadata: dict[str, Any] | None = None,
    ) -> Path:
        collector_dir = self.chunks_dir / collector
        self._mkdir_private(collector_dir)
        target = collector_dir / f"{name}-{page_number:05d}.jsonl"
        with _open_private(target, "w") as handle:
            for record in records:
                handle.write(json.dumps(minimise_user_text(self.valid_text(record)), default=str) + "\n")
        if metadata:
            meta_path = collector_dir / f"{name}-{page_number:05d}.meta.json"
            self._write_json_atomic(meta_path, metadata)
            self._record_artifact(meta_path)
        self._record_artifact(target)
        return target

    def discard_chunk_records(self, chunk_files: list[str]) -> None:
        """Remove this endpoint's chunks and sidecars when its evidence is withheld."""
        from .guarded_io import remove_guarded_output

        discarded = set()
        try:
            for relative in chunk_files:
                path = Path(relative)
                if (len(path.parts) != 3 or path.parts[0] != "chunks" or ".." in path.parts
                        or path.suffix != ".jsonl"):
                    raise ValueError("Expected a chunk path beneath chunks/<collector>")
                target = self.run_dir / path
                for artifact in (target, target.with_suffix(".meta.json")):
                    remove_guarded_output(artifact)
                    discarded.add(str(artifact.relative_to(self.run_dir)))
        finally:
            if discarded:
                self._manifest["artifacts"] = [item for item in self._manifest["artifacts"]
                                               if not isinstance(item, str) or item not in discarded]

    def discard_unreferenced_chunks(self, collector: str) -> None:
        """Remove the collector's stored pages that its raw payload does not name: an earlier session read them."""
        folder = self.chunks_dir / collector
        if not folder.is_dir():
            return
        referenced = _chunk_references(self._safe_load_json(self.raw_dir / f"{collector}.json"))
        stored = {
            f"chunks/{collector}/{path.name.removesuffix('.jsonl').removesuffix('.meta.json')}.jsonl"
            for path in folder.iterdir() if path.name.endswith((".jsonl", ".meta.json"))
        }
        self.discard_chunk_records(sorted(stored - referenced))

    def write_export_records(
        self,
        collector: str,
        operation: str,
        page_number: int,
        records: list[dict[str, Any]],
        metadata: dict[str, Any] | None = None,
    ) -> Path:
        section_dir = self.raw_dir / collector / operation
        self._mkdir_private(section_dir)
        target = section_dir / f"part-{page_number:05d}.jsonl"
        with _open_private(target, "w") as handle:
            for record in records:
                handle.write(json.dumps(minimise_user_text(self.valid_text(record)), default=str) + "\n")
        if metadata:
            meta_path = section_dir / f"part-{page_number:05d}.meta.json"
            self._write_json_atomic(meta_path, metadata)
            self._record_artifact(meta_path)
        self._record_artifact(target)
        return target

    def write_export_summary(self, collector: str, operation: str, payload: dict[str, Any]) -> Path:
        section_dir = self.raw_dir / collector / operation
        self._mkdir_private(section_dir)
        target = section_dir / "summary.json"
        self._write_json_atomic(target, payload)
        self._record_artifact(target)
        return target

    def write_index_records(self, records: list[dict[str, Any]], filename: str = "coverage.jsonl") -> None:
        if not records:
            return
        index_path = self.index_dir / filename
        with _open_private(index_path, "a") as handle:
            for record in records:
                record = self.valid_text(record)
                self.coverage.append(record)
                handle.write(json.dumps(record, default=str) + "\n")
        self._record_artifact(index_path)

    def log_event(self, event: str, message: str, details: dict[str, Any] | None = None) -> None:
        self.audit.log(event, message, details=details)

    def write_diagnostics(self, diagnostics: list[dict[str, Any]]) -> Path:
        path = self.run_dir / "diagnostics.json"
        self._write_json_atomic(path, diagnostics)
        self._record_artifact(path)
        self._manifest["diagnostics_path"] = "diagnostics.json"
        self._manifest["diagnostics_count"] = len(diagnostics)
        return path

    def write_blockers(self, blockers: list[dict[str, Any]]) -> Path:
        path = self.blockers_dir / "blockers.json"
        self._write_json_atomic(path, blockers)
        self._record_artifact(path)
        self._manifest["blocker_count"] = len(blockers)
        self._manifest["blockers_path"] = str(path.relative_to(self.run_dir))
        return path

    def write_normalized(self, name: str, payload: dict[str, Any]) -> Path:
        path = self.normalized_dir / f"{name}.json"
        self._write_json_atomic(path, minimise_user_text(payload))
        self._record_artifact(path)
        return path

    def clear_result_file(self, relative: str, *manifest_keys: str) -> bool:
        """Remove a result file an earlier session wrote (findings, blockers, diagnostics) and the manifest fields about it.

        A fresh run that has nothing to report writes no such file, so a resumed run that has nothing left to report
        must not keep the last session's. Returns whether a file was removed.
        """
        from .guarded_io import remove_guarded_output
        path = self.run_dir / relative
        removed = remove_guarded_output(path)
        for key in manifest_keys:
            self._manifest.pop(key, None)
        self._manifest["artifacts"] = [item for item in self._manifest["artifacts"] if item != relative]
        return removed

    def prune_normalized(self, keep: set[str]) -> list[str]:
        """Remove ``normalized/<name>.json`` files this run does not write, and their artifact entries.

        A resumed run reuses its folder, so a section an earlier session normalized stays on disk unless it is
        removed here. Returns the names removed.
        """
        removed: list[str] = []
        from .guarded_io import remove_guarded_output
        for path in sorted(self.normalized_dir.glob("*.json")):
            if path.stem in keep:
                continue
            if remove_guarded_output(path):
                removed.append(path.stem)
            relative = str(path.relative_to(self.run_dir))
            self._manifest["artifacts"] = [item for item in self._manifest["artifacts"] if item != relative]
        return removed

    def write_ai_safe(self, name: str, payload: dict[str, Any]) -> Path:
        path = self.ai_safe_dir / f"{name}.json"
        self._write_json_atomic(path, minimise_user_text(payload))
        self._record_artifact(path)
        return path

    def write_findings(self, findings: list[dict[str, Any]]) -> Path:
        path = self.findings_dir / "findings.json"
        self._write_json_atomic(path, findings)
        self._record_artifact(path)
        self._manifest["findings_count"] = len(findings)
        self._manifest["findings_path"] = str(path.relative_to(self.run_dir))
        return path

    def write_report_pack(self, payload: dict[str, Any]) -> Path:
        path = self.reports_dir / "report-pack.json"
        self._write_json_atomic(path, payload)
        self._record_artifact(path)
        self._manifest["report_pack_path"] = str(path.relative_to(self.run_dir))
        action_plan = payload.get("action_plan")
        if isinstance(action_plan, list):
            action_plan_path = self.reports_dir / "action-plan.json"
            self._write_json_atomic(action_plan_path, action_plan)
            self._record_artifact(action_plan_path)
            self._manifest["action_plan_path"] = str(action_plan_path.relative_to(self.run_dir))
        return path

    def write_summary(self, item: dict[str, Any]) -> None:
        self.summary["collectors"].append(item)

    def write_bundle(self, metadata: dict[str, Any]) -> None:
        self._manifest["executed_by"] = metadata.get("executed_by")
        self._manifest["schema_version"] = RUN_MANIFEST_SCHEMA_VERSION
        selected_collectors = metadata.get("collectors", [])
        self._manifest["selected_collectors"] = selected_collectors
        self._manifest["collectors"] = selected_collectors
        self._manifest["overall_status"] = metadata.get("overall_status", "partial")
        self._manifest["duration_seconds"] = metadata.get("duration_seconds", 0)
        self._manifest["mode"] = metadata.get("mode", "live")
        self._manifest["auditor_profile"] = metadata.get("auditor_profile", "auto")
        for key in IDENTITY_FIELDS:
            if key in metadata:
                # Unknown/conflicting identity must clear a stale ID on resume.
                self._manifest[key] = metadata[key]
        self._manifest["plane"] = metadata.get("plane", "inventory")
        self._manifest["session_context"] = metadata.get("session_context", {})
        self._manifest["command_line"] = metadata.get("command_line", [])
        self._manifest["time_window"] = {
            "since": metadata.get("since"),
            "until": metadata.get("until"),
        }
        for key in (
            "probe_mode",
            "probe_surface",
            "capability_matrix_path",
            "live_readiness_path",
            "coverage_ledger_path",
            "preflight_path",
            "throttle_mode",
            "collector_preset",
            "waiver_path",
            "toolchain_readiness_path",
            "evidence_index_path",
            "evidence_db_path",
            "auth_path",
            "auth_context_path",
            "data_handling_events",
            "data_handling_path",
            "audit_plan_path",
            "api_inventory_path",
            "autopilot_quality",
            "lab_guard_state",
            "platform",
            "workspace_domain",
            "customer_id",
            "privacy",
            "ai_context_path",
            "validation_path",
            "contract_status",
            "contract_issue_count",
            "schema_contract_version",
            "provider_adapter_version",
            "api_inventory_recorder_version",
            "fixture_provenance",
            "top_limit",
            "sample_truncated",
            "truncated_sections",
            "rule_parameters",
            "product_version",
            "rule_ids",
            "replay_source",
            "as_of",
        ):
            value = metadata.get(key)
            if value is not None:
                self._manifest[key] = value
        waiver_path = self._manifest.get("waiver_path")
        if waiver_path and Path(str(waiver_path)).is_absolute():
            # An absolute waiver path names the operator's machine: the bundle keeps only the file name, labelled as
            # the customer pack and the Google command line label it. A relative path is kept as given.
            self._manifest["waiver_path"] = f"<local-path>/{Path(str(waiver_path)).name}"
        # The manifest identifies the run by its folder name.
        self._manifest["run_dir"] = self.run_dir.name
        self._manifest["audit_log_path"] = "audit-log.jsonl"
        self._manifest["debug_log_path"] = "audit-debug.log"
        if self.audit.command_log_path.exists() and self.audit.command_log_path.stat().st_size > 0:
            self._manifest["audit_command_log_path"] = "audit-command-log.jsonl"
        else:
            self._manifest["artifacts"] = [
                item for item in self._manifest["artifacts"] if item != "audit-command-log.jsonl"
            ]
        if self._manifest.get("session_context"):
            session_context_path = self.run_dir / "session-context.json"
            self._write_json_atomic(session_context_path, self._manifest["session_context"])
            self._manifest["session_context_path"] = str(session_context_path.relative_to(self.run_dir))
            self._record_artifact(session_context_path)

        if self.coverage:
            coverage_path = self.run_dir / "coverage.json"
            self._write_json_atomic(coverage_path, self.coverage)
            self._manifest["coverage_path"] = str(coverage_path.relative_to(self.run_dir))
            self._record_artifact(coverage_path)
            self._manifest["coverage_count"] = len(self.coverage)

        assurance = build_assurance_summary(
            collector_rows=[dict(row) for row in self.summary.get("collectors", []) if isinstance(row, dict)],
            coverage_rows=[dict(row) for row in self.coverage if isinstance(row, dict)],
            sample_truncated=bool(metadata.get("sample_truncated")),
        )
        surface_coverage = build_surface_coverage_map(
            collector_rows=[dict(row) for row in self.summary.get("collectors", []) if isinstance(row, dict)],
            platform=str(metadata.get("platform") or self._manifest.get("platform") or "m365"),
            coverage_rows=[dict(row) for row in self.coverage if isinstance(row, dict)],
        )
        coverage_gaps = build_coverage_gap_summary(
            surface_coverage=surface_coverage,
            collector_rows=[dict(row) for row in self.summary.get("collectors", []) if isinstance(row, dict)],
            coverage_rows=[dict(row) for row in self.coverage if isinstance(row, dict)],
        )
        provider_scorecard = build_provider_scorecard(
            platform=str(metadata.get("platform") or self._manifest.get("platform") or "m365"),
            surface_coverage=surface_coverage,
            coverage_gaps=coverage_gaps,
        )
        self._manifest["assurance"] = assurance
        self._manifest["surface_coverage"] = surface_coverage
        self._manifest["coverage_gaps"] = coverage_gaps
        self._manifest["provider_scorecard"] = provider_scorecard
        identity_fields = {key: self._manifest[key] for key in IDENTITY_FIELDS if key in self._manifest}
        report_pack_path = self.run_dir / str(self._manifest.get("report_pack_path") or "reports/report-pack.json")
        report_pack = self._safe_load_json(report_pack_path)
        if isinstance(report_pack, dict):
            if coverage_gaps:
                report_pack = apply_coverage_gaps_to_report_pack(report_pack, coverage_gaps)
            report_pack.setdefault("summary", {}).update(identity_fields)
            self.write_report_pack(report_pack)
        self.summary["schema_version"] = SUMMARY_SCHEMA_VERSION
        self.summary["tenant_name"] = self._manifest["tenant_name"]
        self.summary.update(identity_fields)
        self.summary["run_id"] = self.run_id
        self.summary["overall_status"] = self._manifest.get("overall_status")
        self.summary["duration_seconds"] = self._manifest.get("duration_seconds", 0)
        self.summary["assurance"] = assurance
        self.summary["surface_coverage"] = surface_coverage
        self.summary["coverage_gaps"] = coverage_gaps
        self.summary["provider_scorecard"] = provider_scorecard
        if self._manifest.get("autopilot_quality"):
            self.summary["autopilot_quality"] = self._manifest["autopilot_quality"]
        # Text that reached the summary or manifest without an entry point is repaired and counted before the note.
        self.summary = self.valid_text(self.summary)
        self._manifest = self.valid_text(self._manifest)
        if self.lone_surrogates_replaced:
            self.summary["lone_surrogates_replaced"] = self.lone_surrogates_replaced
            self.summary["data_quality_notes"] = [
                lone_surrogate_note(self.lone_surrogates_replaced, min(self.lone_surrogates_escaped, self.lone_surrogates_replaced))
            ]
        summary_json_path = self.run_dir / "summary.json"
        summary_md_path = self.run_dir / "summary.md"
        self._write_json_atomic(summary_json_path, self.summary)
        self._record_artifact(summary_json_path)

        lines = [
            "# Audit Summary",
            *summary_outcome_lines(self._manifest, coverage_gaps),
            f"- Run ID: {self.run_id}",
            f"- Tenant: {self._manifest['tenant_name']}",
            f"- Mode: {self._manifest['mode']}",
        ]
        if self.summary.get("partial_workload_notice"):
            lines.append(f"- {self.summary['partial_workload_notice']}")
        lines.extend(f"- Data quality: {note}" for note in self.summary.get("data_quality_notes") or [])
        lines.extend(["", "| Collector | Status | Items | Details |", "| --- | --- | --- | --- |"])
        for row in self.summary.get("collectors", []):
            lines.append(
                f"| {summary_cell(row.get('name'))} | {summary_cell(row.get('status'))} | {row.get('item_count', 0)} "
                f"| {summary_cell(row.get('message', ''))} |"
            )
        if coverage_gaps:
            lines.extend(["", "## Coverage Gaps", ""])
            for gap in coverage_gaps:
                error_classes = ", ".join(gap.get("error_classes") or [])
                detail = f" ({error_classes})" if error_classes else ""
                lines.append(f"- {summary_cell(gap.get('severity'))}: {summary_cell(gap.get('message'))}"
                             f"{summary_cell(detail) if detail else ''}")
        self._write_text_atomic(summary_md_path, "\n".join(lines))
        self._record_artifact(summary_md_path)

        manifest_path = self.run_dir / "run-manifest.json"
        self._write_json_atomic(manifest_path, self._manifest)
        self.harden()

        if not metadata.get("_suppress_completion_log"):
            self.log_event(
                "run.completed",
                "Run complete",
                {
                    "overall_status": self._manifest["overall_status"],
                    "collector_count": len(self.summary.get("collectors", [])),
                    "duration_seconds": self._manifest["duration_seconds"],
                    "contract_status": self._manifest.get("contract_status"),
                    "contract_issue_count": self._manifest.get("contract_issue_count"),
                },
            )


_SUMMARY_SPECIAL = re.compile(r"\\(?=[!-/:-@\[-`{-~])|[\[\]|]")
_SUMMARY_ENTITY = re.compile(r"&(?=#?[A-Za-z0-9]+;)")
SUMMARY_GAP_LIMIT = 5


def summary_cell(value: Any) -> str:
    """One line of literal Markdown for a table cell or list item.

    The engine never imports the product layer, so this mirrors ``auditex.reporting.markdown_inline``: controls and
    line breaks become visible ``<U+XXXX>`` marks, brackets and the cell separator are escaped, ``<`` is an entity.
    """
    text = "" if value is None else str(value)

    def visible(char: str) -> str:
        codepoint = ord(char)
        if (unicodedata.category(char) in {"Cc", "Cf", "Zl", "Zp"} or codepoint in {0x115F, 0x3164}
                or 0xFE00 <= codepoint <= 0xFE0F or 0xE0100 <= codepoint <= 0xE01EF):
            return f"<U+{codepoint:04X}>"
        return char

    shown = "".join(visible(char) for char in text.replace("<U+", "<U+003C>U+"))
    escaped = _SUMMARY_ENTITY.sub("&amp;", _SUMMARY_SPECIAL.sub(lambda match: "\\" + match[0], shown.strip()))
    return escaped.replace("<", "&lt;")


def summary_outcome_lines(manifest: dict[str, Any], coverage_gaps: Any) -> list[str]:
    """The lines that open summary.md: the recorded outcome, contract result, evidence date and the main gaps.

    A missing status stays "not recorded"; a status is never inferred from the absence of problems."""
    status = manifest.get("overall_status")
    contract = manifest.get("contract_status")
    gaps = [gap for gap in coverage_gaps if isinstance(gap, dict)] if isinstance(coverage_gaps, list) else []
    if contract == "invalid":
        outcome = "INVALID - the bundle failed its contract validation; it is not a usable audit"
    elif manifest.get("probe_mode"):
        outcome = "Probe finished - an access check only; it judges no rule and says nothing about the tenant's settings"
    elif status == "ok":
        outcome = f"Finished with {len(gaps)} coverage gap(s); see below" if gaps else "Complete"
        if contract != "valid":
            outcome += " (contract result not recorded)"
    elif status == "partial":
        outcome = "PARTIAL - some coverage is missing; see the gaps below"
    else:
        outcome = "Status not recorded"
    issues = manifest.get("contract_issue_count")
    contract_text = {"valid": "valid", "invalid": "invalid"}.get(str(contract), "not recorded")
    if contract == "invalid" and isinstance(issues, int):
        contract_text = f"invalid ({issues} issue{'' if issues == 1 else 's'}; see validation.json)"
    evidence = manifest.get("as_of") or manifest.get("created_utc")
    lines = [
        f"- Outcome: {summary_cell(outcome)}",
        f"- Contract: {summary_cell(contract_text)}",
        f"- Evidence date: {summary_cell(evidence) if evidence else 'not recorded'}",
        f"- Coverage gaps: {len(gaps)}",
    ]
    if manifest.get("resumed_utc"):
        lines.insert(3, f"- Resumed: {summary_cell(manifest['resumed_utc'])} (a collector carried forward says when it was read)")
    for gap in gaps[:SUMMARY_GAP_LIMIT]:
        lines.append(f"  - {summary_cell(gap.get('severity'))}: {summary_cell(gap.get('message'))}")
    if len(gaps) > SUMMARY_GAP_LIMIT:
        lines.append(f"  - and {len(gaps) - SUMMARY_GAP_LIMIT} more in the Coverage Gaps section below")
    return lines


def _tenant_label(value: Any) -> str | None:
    """A tenant ID or domain in one spelling, so two sessions can be compared."""
    return canonical_tenant_uuid(value) or (value.strip().casefold() or None if isinstance(value, str) else None)


def _token_tenant(details: dict[str, Any]) -> Any:
    """The directory ID in the token of the session that a ``run.started`` event describes."""
    context = details.get("auth_context")
    claims = context.get("token_claims") if isinstance(context, dict) else None
    return claims.get("tenant_id") if isinstance(claims, dict) else None


def _chunk_references(payload: Any) -> set[str]:
    """Every stored page a raw payload names under ``chunk_files``, at any depth."""
    found: set[str] = set()
    pending = [payload]
    while pending:
        item = pending.pop()
        if isinstance(item, dict):
            files = item.get("chunk_files")
            found.update(name for name in files if isinstance(name, str)) if isinstance(files, list) else None
            pending.extend(value for key, value in item.items() if key != "chunk_files")
        elif isinstance(item, list):
            pending.extend(item)
    return found


def _sensitive_users_binding(supplied: SensitiveUsers, entry: object) -> Any:
    """The SS 2.1 summary binding of a written manifest entry, when the tuple is canonical; never the key."""
    from .operator_lists import MAX_ENTRIES
    from .sensitive_users import SensitiveUsersError, _normalise
    from .value_rules.defender_targeted_users import SensitiveUsersBinding

    if type(entry) is not dict or entry.get("supplied") is not True:
        return None
    addresses = supplied.addresses
    if type(addresses) is not tuple or not 1 <= len(addresses) <= MAX_ENTRIES:
        return None
    if any(type(address) is not str for address in addresses) or addresses != tuple(sorted(set(addresses))):
        return None
    try:
        if any(_normalise(address, 1) != address for address in addresses):
            return None
        return SensitiveUsersBinding(entry["count"], entry["hmac_sha256"])
    except (SensitiveUsersError, KeyError, ValueError):
        return None
