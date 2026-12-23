from __future__ import annotations

import base64
import binascii
import functools
import hashlib
import hmac
import inspect
import os
import re
import secrets
import site
import sys
import sysconfig
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from azure_tenant_audit.versioning import package_version

from .command_runner import CommandScope, command_scope
from .features import response_enabled
from .mcp_paths import McpPathError, confine_handler, confine_value, mcp_root
from .mcp_text import (
    SERVER_INSTRUCTIONS,
    TENANT_DATA_SENTENCE,
    TENANT_TEXT_PATHS,
    PagedResult,
    lay_out,
    pointer_matches,
    shape_result,
    shape_text,
)

Handler = Callable[..., dict[str, Any]]


@dataclass(frozen=True)
class McpToolEntry:
    """One MCP tool.

    ``path_args`` name filesystem arguments that are confined to the MCP root (``mcp_paths``);
    ``resource_args`` name inputs whose default is a shipped read-only file and which are confined
    when the caller supplies another value; ``name_args`` name tenant and run names, which become
    part of a run directory name and must not contain a path separator or ``..``. No tool takes a bearer token,
    client secret or auth context: the Microsoft 365 tools take the reader app's client ID, its certificate
    thumbprint and confined paths to its certificate key and password file (``certificate_path``,
    ``certificate_password_file``), and the Google tools take confined paths to credential files
    (``service_account_key``, ``oauth_client``, ``token_cache``), never secret values.
    """

    name: str
    description: str
    read_only_hint: bool
    path_args: tuple[str, ...] = ()
    # True for a read-only tool that still reaches a service (``auditex_google_doctor``); with the tools that write
    # files it is listed only when the operator enables active tools.
    reaches_out: bool = False
    resource_args: tuple[str, ...] = ()
    name_args: tuple[str, ...] = ()

    @property
    def annotations(self) -> dict[str, bool]:
        return {"readOnlyHint": self.read_only_hint}

    @property
    def active(self) -> bool:
        """Writes local files or reaches a service: listed only when active tools are enabled."""
        return not self.read_only_hint or self.reaches_out

    @property
    def client_description(self) -> str:
        """The description the client lists: a tool that reads a run or file says its tenant text is data (F-D)."""
        return f"{self.description} {TENANT_DATA_SENTENCE}" if self.path_args else self.description

    def spec(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.client_description,
            "readOnlyHint": self.read_only_hint,
            "pathArguments": [*self.path_args, *self.resource_args],
            "nameArguments": list(self.name_args),
        }


TOOL_REGISTRY: tuple[McpToolEntry, ...] = (
    McpToolEntry(
        name="auditex_list_collectors",
        description="List Microsoft 365 or Google Workspace collector IDs, required permissions, and query plans.",
        read_only_hint=True,
        resource_args=("config_path",),
    ),
    McpToolEntry(
        name="auditex_list_adapters",
        description="List configured adapters and their dependency requirements.",
        read_only_hint=True,
    ),
    McpToolEntry(
        name="auditex_list_response_actions",
        description="List guarded response actions exposed by the response plane.",
        read_only_hint=True,
    ),
    McpToolEntry(
        name="auditex_list_profiles",
        description="List built-in audit profiles (collector selections for the reader app).",
        read_only_hint=True,
    ),
    McpToolEntry(
        name="auditex_setup_guide",
        description="Build provider setup scopes, roles, admin steps, and verification commands before tenant access; Microsoft 365 uses the reader app with a certificate.",
        read_only_hint=True,
        name_args=("tenant_name",),
    ),
    McpToolEntry(
        name="auditex_contract_schema_manifest",
        description="List versioned output contract schemas shipped with this Auditex build.",
        read_only_hint=True,
        resource_args=("schema_dir",),
    ),
    McpToolEntry(
        name="auditex_run_offline_validation",
        description="Run the offline sample audit to validate local packaging without tenant access.",
        read_only_hint=False,
        path_args=("out_dir",),
        resource_args=("sample_path",),
        name_args=("tenant_name",),
    ),
    McpToolEntry(
        name="auditex_run_certificate_audit",
        description="Run a Microsoft 365 audit as the reader app with its certificate and return the command output. Takes the client ID (else AZURE_CLIENT_ID), the certificate key file and thumbprint; the key password only by environment variable name or file, never a secret value.",
        read_only_hint=False,
        path_args=("out_dir", "certificate_path", "certificate_password_file"),
        name_args=("tenant_name",),
    ),
    McpToolEntry(
        name="auditex_google_doctor",
        description="Check Google Workspace audit dependencies and target auth configuration.",
        read_only_hint=True,
        reaches_out=True,
        path_args=("service_account_key", "oauth_client", "token_cache"),
    ),
    McpToolEntry(
        name="auditex_google_probe",
        description="Run a low-volume Google Workspace capability probe and return command output.",
        read_only_hint=False,
        path_args=("out_dir", "service_account_key", "oauth_client", "token_cache"),
        name_args=("tenant_name",),
    ),
    McpToolEntry(
        name="auditex_run_google_workspace_audit",
        description="Run the Google Workspace audit path with domain delegation or OAuth.",
        read_only_hint=False,
        path_args=("out_dir", "service_account_key", "oauth_client", "token_cache"),
        name_args=("tenant_name", "run_name"),
    ),
    McpToolEntry(
        name="auditex_summarize_run",
        description="Read a completed run directory and return summary, manifest, and diagnostics paths.",
        read_only_hint=True,
        path_args=("run_dir",),
    ),
    McpToolEntry(
        name="auditex_diff_runs",
        description="Compare normalized snapshots between two completed run directories.",
        read_only_hint=True,
        path_args=("run_a", "run_b"),
    ),
    McpToolEntry(
        name="auditex_compare_runs",
        description="Compare multiple completed runs with same-tenant gating and timeline output.",
        read_only_hint=True,
        path_args=("run_dirs",),
    ),
    McpToolEntry(
        name="auditex_normalize_external_assessment",
        description="Normalize a local Maester, ScubaGear, or Monkey365 JSON export in memory, retaining source hashes and evidence pointers and reporting Auditex's own check counts.",
        read_only_hint=True,
        path_args=("input_path",),
    ),
    McpToolEntry(
        name="auditex_compare_external_assessments",
        description="Review exact shared control outcomes across local normalized assessments and an optional completed Microsoft 365 bundle, with strict tenant-ID gating.",
        read_only_hint=True,
        path_args=("assessment_paths", "run_dir"),
    ),
    McpToolEntry(
        name="auditex_probe_live",
        description="Run a live capability probe as the reader app with its certificate and emit capability/toolchain/blocker artifacts. Takes the client ID (else AZURE_CLIENT_ID), the certificate key file and thumbprint, never a secret value.",
        read_only_hint=False,
        path_args=("out_dir", "certificate_path", "certificate_password_file"),
        name_args=("tenant_name",),
    ),
    McpToolEntry(
        name="auditex_probe_summarize",
        description="Read a completed probe run and return capability, toolchain, and blocker artifact paths.",
        read_only_hint=True,
        path_args=("run_dir",),
    ),
    McpToolEntry(
        name="auditex_list_blockers",
        description="Read blocker artifacts from a completed audit or probe run.",
        read_only_hint=True,
        path_args=("run_dir",),
    ),
    McpToolEntry(
        name="auditex_report_preview",
        description="Build an in-memory report preview for a completed run without writing files.",
        read_only_hint=True,
        path_args=("run_dir",),
    ),
    McpToolEntry(
        name="auditex_report_analyze",
        description="Analyze a completed run into auditor score, attack paths, dry-run control simulator, and QA without tenant access.",
        read_only_hint=True,
        path_args=("run_dir",),
    ),
    McpToolEntry(
        name="auditex_local_answer",
        description="Read a completed Microsoft 365 or Google Workspace run's local answer (written by auditex explain or auditex run --explain), re-checked against the run's rule assessment: what is wrong, worst first, then what is right, and how many items used the fixed text. Runs no model and writes nothing.",
        read_only_hint=True,
        path_args=("run_dir",),
    ),
    McpToolEntry(
        name="auditex_api_inventory",
        description="Read the enterprise API call inventory from a completed run bundle.",
        read_only_hint=True,
        path_args=("run_dir",),
    ),
    McpToolEntry(
        name="auditex_permissions_ledger",
        description="Read required, observed, and missing permissions from a completed run bundle.",
        read_only_hint=True,
        path_args=("run_dir",),
    ),
    McpToolEntry(
        name="auditex_proof_table",
        description=(
            "Read finding-to-evidence proof rows from a completed run bundle. counts.proof_rows is the total over "
            "all rules in the run; proof_rows_by_rule gives each shipped Auditex rule's own rows and highest severity "
            "(rows naming no shipped rule are counted in counts.proof_rows_unrecognised_rule)."
        ),
        read_only_hint=True,
        path_args=("run_dir",),
    ),
    McpToolEntry(
        name="auditex_enterprise_handoff",
        description="Read the enterprise customer handoff index for a completed run bundle.",
        read_only_hint=True,
        path_args=("run_dir",),
    ),
    McpToolEntry(
        name="auditex_verify_customer_pack",
        description="Verify a customer handoff pack manifest, required files, and SHA-256 checksums.",
        read_only_hint=True,
        path_args=("pack_dir",),
    ),
    McpToolEntry(
        name="auditex_export_list",
        description="List available report exporters.",
        read_only_hint=True,
    ),
    McpToolEntry(
        name="auditex_notify_preview",
        description="Build the dry-run notification payload for a completed run.",
        read_only_hint=True,
        path_args=("run_dir",),
    ),
    McpToolEntry(
        name="auditex_rules_inventory",
        description="List built-in rule inventory rows with optional routing filters.",
        read_only_hint=True,
    ),
    McpToolEntry(
        name="auditex_run_response_action",
        description="Run a guarded response action in a separate response bundle.",
        read_only_hint=False,
        path_args=("out_dir",),
        name_args=("tenant_name", "run_name"),
    ),
)


# The MCP server lists only offline read tools unless the operator sets this (or starts it with
# --enable-active-tools): then the tools that write local files or reach a service are listed too.
ACTIVE_TOOLS_ENV = "AUDITEX_MCP_ENABLE_ACTIVE_TOOLS"
RESPONSE_TOOLS = frozenset({"auditex_list_response_actions", "auditex_run_response_action"})


def active_tools_enabled() -> bool:
    return str(os.environ.get(ACTIVE_TOOLS_ENV, "")).strip().lower() in {"1", "true", "yes", "on"}


def iter_tool_specs(*, include_response: bool | None = None, include_active: bool | None = None) -> tuple[dict[str, Any], ...]:
    """The listed tools. Response tools follow ``AUDITEX_ENABLE_RESPONSE`` alone; every other active tool
    (``McpToolEntry.active``) follows ``include_active``, by default ``AUDITEX_MCP_ENABLE_ACTIVE_TOOLS``."""
    response = response_enabled() if include_response is None else include_response
    active = active_tools_enabled() if include_active is None else include_active
    return tuple(
        entry.spec()
        for entry in TOOL_REGISTRY
        if (response if entry.name in RESPONSE_TOOLS else active or not entry.active)
    )


class McpToolError(RuntimeError):
    """A tool error whose message carried text that shaping changed; the client receives the shaped message."""


def _is_paging_argument(name: str) -> bool:
    normalised = name.lower().replace("_", "")
    return "page" in normalised or "cursor" in normalised or normalised in {"offset", "limit", "continuationtoken"}


# A path reference is the stable name of a path under the MCP root, separate from its display label. A result's
# path text is shaped for the model (a variation selector shows as <U+FE0F>) and host prefixes are masked, so a
# label need not name the path it came from; the reference always does. A reference is opaque and authenticated:
# only this server process can issue one, so a caller cannot forge a reference to a path it was never given (such
# as another run) or encode a display spelling. Its key is random per process, held in memory and never written,
# so references do not outlive the server.
_PATH_REF_PREFIX = "auditex-path:v2:"
_PATH_REF_BODY = re.compile(r"[A-Za-z0-9_-]+")
_PATH_REF_TAG_BYTES = 16
_PATH_REF_KEY = secrets.token_bytes(32)
_PATH_REF_MAC_KEY = hmac.new(_PATH_REF_KEY, b"auditex-path-ref mac", hashlib.sha256).digest()
_PATH_REF_MASK_KEY = hmac.new(_PATH_REF_KEY, b"auditex-path-ref mask", hashlib.sha256).digest()
# Result fields that name a path: each absolute value under the root gains ``<field>_ref`` (``run_dir_refs`` for the
# list ``run_dirs``), at any depth.
PATH_RESULT_FIELDS = frozenset({"run_dir", "out_dir", "output_dir", "partial_run_dir", "pack_dir", "run_a", "run_b"})
PATH_RESULT_LIST_FIELDS = {"run_dirs": "run_dir_refs"}
# Spellings only a display label holds: a shaped code point or tag run, a masked host path. A plain path argument
# that holds one is refused, so a label shown for one path never resolves to another; pass the reference instead.
_DISPLAY_SPELLING = re.compile(r"<U\+[0-9A-Fa-f]{4,6}>|<\+[0-9]+ tag characters>|\[host path\]")
_VARIATION_SELECTORS = re.compile("[\ufe00-\ufe0f\U000e0100-\U000e01ef]")


def _path_ref_tag(root: Path, relative: bytes) -> bytes:
    """HMAC-SHA256 over the MCP root and the root-relative path (each length-prefixed), cut to 16 bytes."""
    root_bytes = os.fsencode(str(root))
    message = len(root_bytes).to_bytes(8, "big") + root_bytes + relative
    return hmac.new(_PATH_REF_MAC_KEY, message, hashlib.sha256).digest()[:_PATH_REF_TAG_BYTES]


def _path_ref_mask(tag: bytes, length: int) -> bytes:
    """A keystream for ``length`` bytes keyed by the tag (synthetic IV), so the reference does not show its path."""
    stream = b""
    counter = 0
    while len(stream) < length:
        stream += hmac.new(_PATH_REF_MASK_KEY, tag + counter.to_bytes(4, "big"), hashlib.sha256).digest()
        counter += 1
    return stream[:length]


def path_reference(path: str | os.PathLike[str], root: Path | None = None) -> str | None:
    """The reference for an absolute ``path`` under ``root`` (default the MCP root), else None."""
    candidate = Path(path)
    if not candidate.is_absolute():
        return None
    root = root or mcp_root()
    try:
        relative = candidate.relative_to(root)
        if ".." in relative.parts:
            return None
        raw = os.fsencode(str(relative))
    except (ValueError, UnicodeError):
        return None
    tag = _path_ref_tag(root, raw)
    body = tag + bytes(a ^ b for a, b in zip(raw, _path_ref_mask(tag, len(raw)), strict=True))
    return _PATH_REF_PREFIX + base64.urlsafe_b64encode(body).decode("ascii").rstrip("=")


def _resolve_path_reference(value: str, name: str) -> str:
    """The root-relative path a reference this process issued names; any other reference is refused before the path
    is resolved, with an error that names no path."""
    refused = McpPathError(f"{name} is not a path reference this server issued; pass a _ref value from a result of "
                           f"this server process")
    body = value[len(_PATH_REF_PREFIX):] if value.startswith(_PATH_REF_PREFIX) else None
    if body is None or not _PATH_REF_BODY.fullmatch(body):
        raise refused
    try:
        raw = base64.b64decode(body + "=" * (-len(body) % 4), altchars=b"-_", validate=True)
    except (ValueError, binascii.Error):
        raise refused from None
    if base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=") != body or len(raw) <= _PATH_REF_TAG_BYTES:
        raise refused
    tag, masked = raw[:_PATH_REF_TAG_BYTES], raw[_PATH_REF_TAG_BYTES:]
    relative = bytes(a ^ b for a, b in zip(masked, _path_ref_mask(tag, len(masked)), strict=True))
    if not hmac.compare_digest(tag, _path_ref_tag(mcp_root(), relative)):
        raise refused
    decoded = os.fsdecode(relative)
    if Path(decoded).is_absolute() or ".." in Path(decoded).parts:  # never issued; kept as a second fence
        raise refused
    return decoded


def _path_argument(value: Any, name: str) -> Any:
    """A path argument as the handler takes it: a reference checked and resolved to its root-relative path, a list
    item by item; a plain path with a display-only spelling, or an unissued reference, is refused."""
    if isinstance(value, (list, tuple)):
        return [_path_argument(item, name) for item in value]
    if not isinstance(value, str):
        return value
    if value.startswith("auditex-path:"):
        return _resolve_path_reference(value, name)
    if _DISPLAY_SPELLING.search(value):
        raise McpPathError(
            f"{name} holds a display label (such as <U+FE0F> or [host path]), which may not name the path it was "
            f"shown for; pass the path's reference from the matching _ref field instead"
        )
    return value


def _add_path_references(result: Any, root: Path) -> Any:
    """``result`` with ``<field>_ref`` beside each path field (``PATH_RESULT_FIELDS``) whose value is under ``root``."""
    if isinstance(result, list):
        return [_add_path_references(item, root) for item in result]
    if not isinstance(result, dict):
        return result
    out = {key: _add_path_references(value, root) for key, value in result.items()}
    for key, value in result.items():
        if key in PATH_RESULT_FIELDS and isinstance(value, str) and f"{key}_ref" not in result:
            if (ref := path_reference(value, root)) is not None:
                out[f"{key}_ref"] = ref
        elif key in PATH_RESULT_LIST_FIELDS and isinstance(value, list) and PATH_RESULT_LIST_FIELDS[key] not in result:
            refs = [path_reference(item, root) if isinstance(item, str) else None for item in value]
            if any(ref is not None for ref in refs):
                out[PATH_RESULT_LIST_FIELDS[key]] = refs
    return out


# The last results that were cut into pages, so that reading the next page does not build the whole result again. A
# page is served from here only while every file the result was read from is as it was (``_files_state``); page 1 is
# always built anew. Held in memory only.
_PAGED_RESULTS_KEPT = 2
_PAGED_RESULTS: list[tuple[Any, Any, PagedResult]] = []
_PAGED_RESULTS_LOCK = threading.Lock()
# A folder with more files than this is not a run whose pages are worth keeping; it is not listed to its end.
_FILES_STATE_MAX = 100_000


def _files_state(entry: McpToolEntry, arguments: Mapping[str, Any], root: Path) -> tuple[Any, ...] | None:
    """The state (path, device, inode, size, change times) of every file under the tool's path arguments, read without
    opening one; None when one is refused or cannot be listed, and then nothing is kept."""
    state: list[Any] = []

    def add(path: str) -> None:
        if len(state) >= _FILES_STATE_MAX:
            raise ValueError("too many files")
        info = os.lstat(path)
        state.append((path, info.st_mode, info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns))

    def refuse(error: OSError) -> None:
        raise error

    try:
        for name in (*entry.path_args, *entry.resource_args):
            confined = confine_value(arguments.get(name), argument=name, root=root)
            for top in confined if isinstance(confined, list) else [confined] if confined else []:
                add(top)
                for folder, _folders, files in os.walk(top, onerror=refuse) if os.path.isdir(top) else ():
                    add(folder)
                    for name in files:
                        add(os.path.join(folder, name))
    except (McpPathError, OSError, RuntimeError, ValueError):
        return None
    return tuple(sorted(state))


def _kept_pages(key: Any, state: Any) -> PagedResult | None:
    with _PAGED_RESULTS_LOCK:
        return next((paged for kept_key, kept_state, paged in _PAGED_RESULTS
                     if kept_key == key and kept_state == state), None)


def _keep_pages(key: Any, state: Any, paged: PagedResult) -> None:
    with _PAGED_RESULTS_LOCK:
        others = [kept for kept in _PAGED_RESULTS if kept[0] != key]
        _PAGED_RESULTS[:] = [*others[-(_PAGED_RESULTS_KEPT - 1):], (key, state, paged)]


def serve_handler(entry: McpToolEntry, handler: Handler) -> Handler:
    """The handler as the MCP client calls it: arguments confined (``mcp_paths``), the result shaped (``mcp_text``).

    A tenant or run name that shaping would change, other than by its variation selectors, or that holds a display
    spelling, is refused. Path fields in the result gain references (``path_reference``) that a later call passes as
    path arguments; a plain path argument holding a display spelling, or a reference this process did not issue, is
    refused. A writing tool names its run (``run_dir``) only as the command itself reports it (``command_runner``),
    never from a directory listing another call could change. An error message that shaping would change is raised
    again as ``McpToolError`` with the shaped message. The result is
    scrubbed using the tool's evidence field definitions, then held to the response budget
    (``mcp_text.lay_out``). A read-only tool takes ``result_page`` to read the
    rest of a cut result (a tool that writes is not run again to page, so its cut result is not paged); the later
    pages of a result read from files come from the layout page 1 made while those files are unchanged.
    """
    confined = confine_handler(entry, handler)
    signature = inspect.signature(confined)
    pageable = entry.read_only_hint and not entry.reaches_out

    @functools.wraps(confined)
    def served(*args: Any, **kwargs: Any) -> Any:
        page = kwargs.pop("result_page", 1) if pageable else 1
        if isinstance(page, bool) or not isinstance(page, int) or page < 1:
            raise ValueError("result_page must be a whole number from 1")
        bound = signature.bind_partial(*args, **kwargs)
        for name in (*entry.path_args, *entry.resource_args):
            if name in bound.arguments:
                bound.arguments[name] = _path_argument(bound.arguments[name], name)
        for name in entry.name_args:
            value = bound.arguments.get(name)
            plain = _VARIATION_SELECTORS.sub("", value) if isinstance(value, str) else value
            if isinstance(plain, str) and (shape_text(plain) != plain or _DISPLAY_SPELLING.search(plain)):
                raise McpPathError(f"{name} must not contain control, format or tag characters, chat special tokens "
                                   f"or display spellings such as <U+FE0F>")
        key = state = None
        if pageable and entry.path_args:
            root = mcp_root()
            key = (served, str(root), repr(sorted(bound.arguments.items())))
            state = _files_state(entry, bound.arguments, root)
            if page > 1 and state is not None and (kept := _kept_pages(key, state)) is not None:
                return kept.page(page)
        try:
            result = confined(*bound.args, **bound.kwargs)
        except Exception as exc:
            message = str(exc)
            if shape_text(message) != message:
                raise McpToolError(shape_text(_scrub_host_paths(message, _response_root(), error_text=True))) from None
            raise
        # The rendered report combines evidence and host diagnostics in a single string.
        # So may a finding's returned value: for a failed read it is the error text.
        tenant_paths = tuple(path for path in TENANT_TEXT_PATHS.get(entry.name, ())
                             if path != "/content" and not path.endswith("/returned_value/**"))
        result = _add_path_references(result, mcp_root()) if entry.path_args else result
        result = _scrub_host_paths(result, _response_root(), tenant_paths=tenant_paths)
        paged = lay_out(entry.name, shape_result(entry.name, result), page=page, pageable=pageable)
        # Kept only when the files did not change while the result was built from them.
        if paged.later and state is not None and _files_state(entry, bound.arguments, root) == state:
            _keep_pages(key, state, paged)
        return paged.page(page)

    if not pageable:
        parameters = [p for p in signature.parameters.values() if not _is_paging_argument(p.name)]
        served.__signature__ = signature.replace(parameters=parameters)  # type: ignore[attr-defined]
    if pageable:
        extra = inspect.Parameter("result_page", inspect.Parameter.KEYWORD_ONLY, default=1, annotation=int)
        served.__signature__ = signature.replace(parameters=[*signature.parameters.values(), extra])  # type: ignore[attr-defined]
    return served


def served_handlers(handlers: Mapping[str, Handler], **listing: Any) -> dict[str, Handler]:
    """The listed tools' handlers as served (``serve_handler``); ``listing`` goes to ``iter_tool_specs``."""
    enabled_names = {item["name"] for item in iter_tool_specs(**listing)}
    served: dict[str, Handler] = {}
    for entry in TOOL_REGISTRY:
        if entry.name not in enabled_names or entry.name not in handlers:
            continue
        handler = handlers[entry.name]
        handler.__name__ = entry.name
        served[entry.name] = serve_handler(entry, handler)
    return served


# A tool error the client receives is shaped (``shape_text``) and at most this many characters; an argument that fails
# the SDK's validation is named with the reason only, never its value.
ERROR_MAX_CHARS = 2_000
_NAME_MAX_CHARS = 80
_ERRORS_LISTED = 8


def _bounded(text: str, limit: int) -> str:
    text = shape_text(text)
    return text if len(text) <= limit else f"{text[:limit]}…<{len(text) - limit} chars omitted>"


def _argument_errors(error: BaseException) -> list[dict[str, Any]] | None:
    """The SDK's argument validation errors (pydantic, model ``<tool>Arguments``) without their input, else None."""
    errors = getattr(error, "errors", None)
    title = getattr(error, "title", "")
    if not callable(errors) or not isinstance(title, str) or not title.endswith("Arguments"):
        return None
    try:
        return list(errors(include_url=False, include_input=False, include_context=False))
    except TypeError:
        return None


def client_error_text(tool: str, error: BaseException, *, known: bool = True) -> str:
    """What the client is told when a call fails: never a submitted argument value, always shaped and bounded."""
    root = _response_root()
    prefixes = _host_prefixes()

    def bounded(text: str, limit: int) -> str:
        return _bounded(_scrub_host_paths(text, root, prefixes, error_text=True), limit)

    name = bounded(tool, _NAME_MAX_CHARS)
    if not known:
        return f"Unknown tool: {name}"
    cause = error.__cause__ if error.__cause__ is not None else error
    found = _argument_errors(cause)
    if found is not None:
        parts = []
        for item in found[:_ERRORS_LISTED]:
            where = ".".join(str(part) for part in item.get("loc", ())) or "arguments"
            reason = str(item.get("type") or "invalid").replace("_", " ")
            parts.append(f"{bounded(where, _NAME_MAX_CHARS)} ({bounded(reason, _NAME_MAX_CHARS)})")
        more = f"; {len(found) - _ERRORS_LISTED} more" if len(found) > _ERRORS_LISTED else ""
        return f"Invalid arguments for {name}: {'; '.join(parts)}{more}"
    return bounded(f"Error executing tool {tool}: {cause}", ERROR_MAX_CHARS)


_PATH_SPLIT_CHARS = " \t\"'<>:,;()[]{}"
_UNC = r"[\\/]{2,}"
_DEVICE = rf"{_UNC}[?.][\\/]+"
_DEVICE_TARGET = rf"{_DEVICE}(?:[A-Za-z]:|(?i:Volume)\{{[A-Fa-f0-9-]+\}})?"
_WINDOWS_ABSOLUTE = rf"(?:[A-Za-z]:[\\/]|{_UNC})"
_PATH_PART = r"[^\s\"'<>:,;()\[\]{}]"
_POSIX_HOST_ROOTS = ("/Users", "/home", "/Volumes", "/private", "/var/folders", "/tmp", "/var/tmp", "/opt", "/srv")


def _host_path_pattern(
    windows_prefixes: list[str], posix_prefixes: list[str], *, error_text: bool, fragment_hosts: tuple[str, ...] = (),
) -> re.Pattern[str]:
    # Known Windows roots and profiles can have spaces or brackets even in unquoted messages.
    known_windows = "|".join(r"[\\/]+".join(map(re.escape, re.split(r"[\\/]", path))) for path in windows_prefixes)
    boundary = r"[\\/\s\"'<>:,;()\[\]{}]|$"
    known = rf"(?:{_DEVICE})?(?i:{known_windows})(?={boundary}){_PATH_PART}*|" if known_windows else ""
    known_posix = "|".join(map(re.escape, posix_prefixes))
    literal = rf"(?P<literal>{known_posix})(?={boundary})(?:/{_PATH_PART}*)?|" if known_posix else ""
    drive = r"[A-Za-z]:" if error_text else r"[A-Za-z]:(?=[\\/])"
    glued_drive = rf"|(?P<glued_drive>(?<=\w)[A-Za-z]:[\\/]{_PATH_PART}*)" if error_text else ""
    # A fragment whose body, after any run of leading separators, starts with this host's MCP root, a host prefix or
    # its configured temp directory is left to the path alternatives below, which mask it. Any other fragment is an
    # evidence anchor and keeps its meaning, even one spelt like a host root (``#/tmp/records/3`` is a JSON pointer).
    hosts = "|".join(re.escape(host.lstrip("/")) for host in sorted(fragment_hosts, key=len, reverse=True))
    not_host = rf"(?![\\/]+(?:{hosts})(?={boundary}))" if hosts else ""
    fragment = rf"|(?P<fragment>#{not_host}/{_PATH_PART}*)" if not error_text else ""
    url = r"[^\s\"'<>]+" if error_text else r"[^\s\"'<>/]*(?:<[\w.-]+>[^\s\"'<>/]*)*(?:/[^\s\"'<>]*)?"
    return re.compile(
        rf"(?P<url>(?i:https?)://{url})"
        rf"{fragment}"
        rf"|(?P<quote>[\"']){_WINDOWS_ABSOLUTE}[^\"'\r\n]*(?P=quote)"
        rf"|(?<![\w/])(?P<windows>{known}(?:{drive}|{_DEVICE_TARGET}|{_UNC}){_PATH_PART}+)"
        rf"{glued_drive}"
        rf"|(?<![\w/])(?:{literal}/{_PATH_PART}+)"
    )


def _host_prefixes() -> tuple[str, ...]:
    import auditex
    import azure_tenant_audit

    paths = [sys.prefix, sys.base_prefix, sys.executable, str(Path.home()),
             *site.getsitepackages(), site.getusersitepackages(), *sysconfig.get_paths().values(),
             str(Path(auditex.__file__).resolve().parent), str(Path(azure_tenant_audit.__file__).resolve().parent)]
    prefixes = {candidate for path in paths if path
                for candidate in (os.path.abspath(path), str(Path(path).resolve())) if candidate != os.path.abspath(os.sep)}
    return tuple(prefixes)


def _scrub_host_paths(
    value: Any,
    root: str,
    prefixes: tuple[str, ...] | None = None,
    *,
    tenant_paths: tuple[str, ...] = (),
    error_text: bool = False,
) -> Any:
    """Mask host paths lexically, with exemptions supplied only by the tool's evidence projection."""
    if prefixes is None:
        prefixes = _host_prefixes()

    windows_prefixes = [
        path for path in sorted({root, *prefixes}, key=len, reverse=True)
        if re.match(_WINDOWS_ABSOLUTE, path) and any(char in path for char in _PATH_SPLIT_CHARS if char != ":")
    ]
    # Read configured temp paths lexically. Discovering a writable temp directory would probe the filesystem.
    temp_paths = tuple(os.environ.get(name, "").rstrip("/") for name in ("TMPDIR", "TEMP", "TMP"))
    posix_prefixes = {
        prefix for prefix in (*prefixes, *_POSIX_HOST_ROOTS, *temp_paths) if prefix.startswith("/") and prefix != "/"
    }
    literal_prefixes = sorted(
        (prefix for prefix in {root, *posix_prefixes}
         if prefix.startswith("/") and any(char in prefix for char in _PATH_SPLIT_CHARS)),
        key=len, reverse=True,
    )
    # Exact matches only: generic roots such as /tmp or /srv are not guessed, so pointers spelt like them survive.
    fragment_hosts = tuple(
        prefix for prefix in {root, *prefixes, *temp_paths} if prefix.startswith("/") and prefix.strip("/")
    )
    result_pattern = _host_path_pattern(windows_prefixes, literal_prefixes, error_text=False,
                                        fragment_hosts=fragment_hosts)
    error_pattern = _host_path_pattern(windows_prefixes, literal_prefixes, error_text=True)

    def scrub_text(value: str, *, diagnostic: bool = False) -> str:
        strict = error_text or diagnostic

        def replace(match: re.Match[str]) -> str:
            path = match[0]
            if match["url"] or (not strict and match["fragment"]):
                return path
            if quote := match["quote"]:
                return f"{quote}[host path]{quote}"
            if match["windows"] or (strict and match["glued_drive"]):
                return "[host path]"
            if root != "/" and (path == root or path.startswith(root + "/")):
                return path[len(root) + 1:] if path != root else "[host path]"
            if strict:
                return "[host path]"
            if literal_prefixes and (literal := match["literal"]) is not None:
                return "[host path]" + path[len(literal):]
            if any(path == prefix or path.startswith(prefix + "/") for prefix in posix_prefixes):
                return "[host path]"
            return path

        return (error_pattern if strict else result_pattern).sub(replace, value)

    def walk(node: Any, pointer: str = "", *, tenant: bool = False, diagnostic: bool = False) -> Any:
        tenant = not diagnostic and (tenant or any(pointer_matches(pointer, pattern) for pattern in tenant_paths))
        if isinstance(node, str):
            return node if tenant else scrub_text(node, diagnostic=diagnostic)
        if isinstance(node, dict):
            scrubbed: dict[Any, Any] = {}
            for key, item in node.items():
                child = pointer + "/" + str(key).replace("~", "~0").replace("/", "~1")
                # Diffs contain locally generated records and error fields alongside collected values.
                local = diagnostic or key in {"error", "error_message", "exception", "traceback", "diagnostic", "diagnostics"}
                local = local or (isinstance(key, str) and key.endswith("_error"))
                if pointer.endswith("/changes"):
                    local = local or key in {
                        "auth_context", "capability_matrix", "collection_gaps", "coverage_ledger",
                        "normalization_coverage", "probe_capability", "toolchain_readiness",
                    }
                if pointer.endswith("/drift_summary"):
                    local = local or key in {"accepted_risk_summary", "stale_accepted_risks"}
                base_key = scrub_text(key, diagnostic=diagnostic) if not tenant and isinstance(key, str) else key
                new_key = base_key
                number = 2
                while new_key in scrubbed:
                    new_key = f"{base_key} <dup {number}>"
                    number += 1
                if not local and key == "json_pointer" and isinstance(item, str) and item.startswith(("/", "#/")):
                    scrubbed[new_key] = item
                else:
                    scrubbed[new_key] = walk(item, child, tenant=tenant, diagnostic=local)
            return scrubbed
        if isinstance(node, (list, tuple)):
            return [
                walk(item, f"{pointer}/{index}", tenant=tenant, diagnostic=diagnostic)
                for index, item in enumerate(node)
            ]
        if node is None or isinstance(node, (bool, int, float)):
            return node
        return scrub_text(str(node), diagnostic=diagnostic)

    return walk(value)


def _response_root() -> str:
    try:
        return str(mcp_root()).rstrip("/") or "/"
    except Exception:
        return "/"


def build_mcp_server(server_class: type, name: str = "auditex", **settings: Any) -> Any:
    """An SDK server (``server_class``, the SDK's ``MCPServer``) whose tools run off its event loop, and whose failed
    calls reach the client as ``client_error_text``.

    The SDK validates arguments before a handler runs and its message quotes each rejected value; the server catches
    every failure of a call and sends the shaped, bounded text instead.
    """
    from mcp.server.mcpserver.exceptions import ToolError

    active_names = {entry.name for entry in TOOL_REGISTRY if entry.active}
    # Read tools run one at a time, as they always did; a command runs beside them, and only one at a time.
    readers: list[Any] = []
    command_lane = threading.Lock()
    running: list[str] = []

    def run_alone(name: str, call: Callable[[], Any]) -> Any:
        """Run a command tool unless another one is still at work: two audits would read the tenant side by side, and
        a client that gave up waiting usually asks again while the first audit runs."""
        if not command_lane.acquire(blocking=False):
            return {
                "returncode": None,
                "error_class": "command_running",
                "error": f"{running[0] if running else 'another command'} is still running on this server; nothing was "
                         "started. Wait for it to finish or cancel its request, then call again.",
            }
        try:
            running[:] = [name]
            return call()
        finally:
            running.clear()
            command_lane.release()

    def off_the_event_loop(name: str, handler: Handler) -> Callable[..., Any]:
        """The handler in a worker thread, so that the server keeps answering while it works. A command is stopped
        when its request is cancelled or the client goes away; a read tool is left to finish."""
        import anyio.to_thread  # a dependency of the SDK, needed only where its server class is

        if not readers:
            readers.append(anyio.CapacityLimiter(1))

        @functools.wraps(handler)
        async def call(*args: Any, **kwargs: Any) -> Any:
            if name not in active_names:
                return await anyio.to_thread.run_sync(functools.partial(handler, *args, **kwargs), limiter=readers[0])
            scope = CommandScope()

            def work() -> Any:
                with command_scope(scope):
                    return run_alone(name, functools.partial(handler, *args, **kwargs))

            try:
                return await anyio.to_thread.run_sync(work, abandon_on_cancel=True)
            except anyio.get_cancelled_exc_class():
                scope.stop()
                raise

        return call

    class AuditexMCPServer(server_class):  # type: ignore[misc, valid-type]
        def add_tool(self, fn: Handler, name: str | None = None, **metadata: Any) -> None:
            name = name or fn.__name__
            super().add_tool(off_the_event_loop(name, fn), name=name, **metadata)

        async def call_tool(self, name: str, arguments: dict[str, Any], context: Any = None) -> Any:
            entry = next((item for item in TOOL_REGISTRY if item.name == name), None)
            if entry and (not entry.read_only_hint or entry.reaches_out):
                if any(_is_paging_argument(key) for key in arguments):
                    raise ToolError("Paging is unavailable for active tools")
                tool = self._tool_manager.get_tool(name)
                if tool is not None and set(arguments) - set(tool.parameters.get("properties", {})):
                    raise ToolError("Invalid arguments for active tool")
            try:
                return await super().call_tool(name, arguments, context)
            except Exception as error:
                known = self._tool_manager.get_tool(name) is not None
                raise ToolError(client_error_text(name, error, known=known)) from None

    settings.setdefault("instructions", SERVER_INSTRUCTIONS)
    settings.setdefault("version", package_version())  # the SDK sends an empty version otherwise
    return AuditexMCPServer(name, **settings)


def register_mcp_tools(server: Any, handlers: Mapping[str, Handler], *, include_active: bool | None = None) -> None:
    entries = {entry.name: entry for entry in TOOL_REGISTRY}
    for name, handler in served_handlers(handlers, include_active=include_active).items():
        _tool_decorator(server, entries[name])(handler)


def _tool_decorator(server: Any, entry: McpToolEntry) -> Callable[[Handler], Handler]:
    metadata = {
        "name": entry.name,
        "description": entry.client_description,
        "annotations": entry.annotations,
    }
    try:
        return server.tool(**metadata)
    except TypeError:
        return server.tool()
