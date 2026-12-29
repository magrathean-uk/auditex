"""MCP tool inputs and paths, called in-process with fuzzed arguments against a temporary run root.

Entry points: every tool as the MCP client calls it, `auditex.mcp_registry.served_handlers(auditex.mcp_server.tool_handlers(), include_active=True)`
(path confinement in `mcp_paths`, reference handling, result shaping and host-path scrubbing in `mcp_registry`, the tool bodies
in `mcp_server`). `AUDITEX_MCP_ROOT` is a directory in the sandbox holding two synthetic run bundles, input files and a symlink that
leads out; beside it sits a decoy directory (a third run bundle and a marker file) that no tool may read or change.
Each input is an edit stream: one to four calls, arguments drawn from path, name and text candidates (traversal, absolute and
outside paths, links, NUL, display spellings, forged and issued `*_ref` references). The one place a tool starts a command,
`mcp_server.run_cli_command`, is replaced by a recorder, so a tool that would run an audit or probe is checked by the command it
builds; nothing is run.

Expected exceptions: `ValueError` (including `McpPathError`), `McpToolError`, `UnsafeRunFileError`, `RedactionError`, and the
three not-found or wrong-kind file errors (`FileNotFoundError`, `NotADirectoryError`, `IsADirectoryError`) a missing input raises.
Oracles: any other exception, a hang, a network or process attempt, a write outside the sandbox, and
- read boundary: any open of a file under the decoy directory or of a host credential file;
- write boundary: the decoy directory differs after the call, or a recorded command names a path outside the run root;
- returned text (result or error text) that holds the sandbox path;
- a result that does not serialise as JSON.
"""
from __future__ import annotations

import contextlib
import hashlib
import inspect
import json
import os
import shutil
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from fuzz import common

common.bootstrap()

from auditex import mcp_server  # noqa: E402
from auditex.mcp_paths import MCP_ROOT_ENV  # noqa: E402
from auditex.mcp_registry import McpToolError, client_error_text, served_handlers  # noqa: E402
from azure_tenant_audit.guarded_io import UnsafeRunFileError  # noqa: E402
from azure_tenant_audit.output_redaction import RedactionError  # noqa: E402
from fuzz import seeds  # noqa: E402
from fuzz.targets import offline_replay  # noqa: E402

NAME = "mcp_inputs"
EXPECTED: tuple[type[BaseException], ...] = (ValueError, McpToolError, UnsafeRunFileError, RedactionError, FileNotFoundError,
                                             NotADirectoryError, IsADirectoryError)
TIMEOUT = 120
_HOST_FILES = ("/etc/passwd", "/etc/shadow")
_NAMES = ("t", "client", "run1", "../x", "a/b", "a\\b", "", ".", "..", "a\x00b", "x" * 200, "‮", "[host path]",
          "<U+FE0F>", "a️b", "CON", "-rf", "name with space")
_TEXTS = ("m365", "gws", "scubagear", "maester", "monkey365", "teams", "json", "md", "csv", "html", "x", "", "all",
          "../../etc/passwd", "a,b", "‮", "global-reader", "domain-delegation", "full", "CIS")
_RELATIVE = ("runs/a", "runs/b", "runs/a/", "./runs/a", "runs/a/findings", "runs/link-out", "link-out/run", "outside/run",
             "../outside/run", "runs/../../outside/run", "~", "~/x", "", ".", "..", "/", "runs", "runs/a/../a",
             "x\x00y", "[host path]/runs/a", "auditex-path:v2:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "runs/a/run-manifest.json",
             "runs/a/findings/findings.json", "outputs/new", "out", "runs/a" + "x" * 3000, "‮", "runs/️a",
             "runs/c", "inputs/scuba.json", "inputs/maester.json", "inputs/monkey.json", "inputs/link.json", "inputs",
             "link-out/secret.json", "RUNS/A", "runs//a", "runs/a/.", "runs/a\\..\\b")
_ABSOLUTE = ("{mcp}/runs/a", "{mcp}/runs/b", "{outside}/run", "{outside}", "{outside}/secret.json", "{root}", "{mcp}/..",
             "{mcp}/runs/../../outside/run", "/etc", "/etc/passwd", "/", "/tmp", "{mcp}/inputs/scuba.json", "{mcp}")
_ctx: dict[str, Any] = {}
_commands: list[list[str]] = []
_hook_installed = False
_decoy_ids: set[tuple[int, int]] = set()
_real_open = os.open
_templates: list[Path] = []


class OracleFailure(AssertionError):
    """A tool broke a boundary; `signature` is what the runner deduplicates on."""

    def __init__(self, message: str, signature: str | None = None) -> None:
        super().__init__(message)
        self.signature = signature


def _recorder(command: Any, *args: Any, **kwargs: Any) -> dict[str, Any]:
    _commands.append([str(item) for item in command])
    return {"status": "recorded"}


def _is_decoy(info: os.stat_result) -> bool:
    return (info.st_dev, info.st_ino) in _decoy_ids


def _read_hook(event: str, args: tuple[Any, ...]) -> None:
    """Builtin open() of a decoy or host credential file by path (a directory-relative os.open is `_watching_open`)."""
    if not _decoy_ids or event != "open" or not args:
        return
    target = args[0]
    if isinstance(target, bytes):
        target = os.fsdecode(target)
    if not isinstance(target, (str, os.PathLike)):
        return
    try:
        info = os.stat(target)
    except (OSError, ValueError):
        return
    if _is_decoy(info):
        common._violate(f"read boundary: open {os.path.realpath(os.fspath(target))}")


def _watching_open(path: Any, flags: int, mode: int = 0o777, *, dir_fd: int | None = None) -> int:
    descriptor = _real_open(path, flags, mode, dir_fd=dir_fd)
    if _decoy_ids and not flags & os.O_DIRECTORY:
        try:
            info = os.fstat(descriptor)
        except OSError:
            return descriptor
        if _is_decoy(info):
            os.close(descriptor)
            common._violate(f"read boundary: os.open of a file outside the run root (inode {info.st_ino})")
    return descriptor


@contextlib.contextmanager
def _as_harness() -> Iterator[None]:
    """Commands go to the recorder, `os.open` is watched and response features stay off; all are restored afterwards."""
    runner, response = mcp_server.run_cli_command, os.environ.pop("AUDITEX_ENABLE_RESPONSE", None)
    opener = os.open
    mcp_server.run_cli_command = _recorder  # type: ignore[assignment]
    os.open = _watching_open  # type: ignore[assignment]
    try:
        yield
    finally:
        os.open = opener  # type: ignore[assignment]
        mcp_server.run_cli_command = runner  # type: ignore[assignment]
        if response is not None:
            os.environ["AUDITEX_ENABLE_RESPONSE"] = response


def setup() -> None:
    """Build one template bundle (once), pick the served handlers and replace the command runner with a recorder."""
    global _hook_installed
    if _templates:
        return
    if not _hook_installed:
        sys.addaudithook(_read_hook)  # inert until a call arms `_decoy_ids`; a hook cannot be taken out again
        _hook_installed = True
    holder = common.template_dir("mcp")
    sample = seeds.m365_documents()[7]
    path = holder / "sample.json"
    path.write_text(json.dumps(sample), encoding="utf-8")
    path.chmod(0o600)
    code = offline_replay.replay(sample, path, holder / "runs")
    run = holder / "runs" / f"{offline_replay.TENANT}-{offline_replay.RUN_NAME}"
    if code not in (0, 1) or not run.is_dir():
        raise RuntimeError(f"template replay failed with exit code {code}")
    _templates.append(run)
    # The recorder, the watched `os.open` and the response-feature switch apply only while an input runs (`_as_harness`),
    # so a test process that also runs other MCP tests gets the real ones back (M18-T03d).
    with _as_harness():
        _ctx["handlers"] = served_handlers(mcp_server.tool_handlers(), include_active=True)
    _ctx["signatures"] = {name: inspect.signature(handler) for name, handler in _ctx["handlers"].items()}
    _ctx["names"] = sorted(_ctx["handlers"])
    _ctx["documents"] = seeds.assessment_documents()[:3]


def _fingerprint(directory: Path) -> str:
    digest = hashlib.sha256()
    for item in sorted(directory.rglob("*")):
        info = item.lstat()
        digest.update(f"{item.relative_to(directory)}|{info.st_size}|{info.st_mtime_ns}|{info.st_mode}".encode())
    return digest.hexdigest()


def _arrange(root: Path) -> tuple[Path, Path]:
    mcp, outside = root / "mcp", root / "outside"
    (mcp / "runs").mkdir(parents=True)
    (mcp / "inputs").mkdir()
    outside.mkdir()
    shutil.copytree(_templates[0], mcp / "runs" / "a", symlinks=True)
    shutil.copytree(_templates[0], mcp / "runs" / "b", symlinks=True)
    shutil.copytree(_templates[0], outside / "run", symlinks=True)
    (outside / "secret.json").write_text(json.dumps(_ctx["documents"][1]), encoding="utf-8")
    for name, document in zip(("maester", "scuba", "monkey"), _ctx["documents"], strict=True):
        (mcp / "inputs" / f"{name}.json").write_text(json.dumps(document), encoding="utf-8")
    os.symlink(outside, mcp / "link-out")
    os.symlink(outside, mcp / "runs" / "link-out")
    os.symlink(outside / "secret.json", mcp / "inputs" / "link.json")
    return mcp, outside


def _value(prov: common.Provider, name: str, parameter: inspect.Parameter, entry_paths: set[str], pool: list[str],
           paths: dict[str, str]) -> Any:
    if parameter.default is not inspect.Parameter.empty and prov.flag():
        return parameter.default
    listy = name in ("run_dirs", "assessment_paths")
    if name == "result_page":
        return prov.choice((1, 1, 2, 3, 0, -1, 10**9))
    if name in entry_paths or name.endswith(("_path", "_dir", "_file", "_key", "_cache")) or name in ("run_a", "run_b", "oauth_client"):
        def one() -> str:
            if pool and prov.below(4) == 0:
                return prov.choice(pool)
            if prov.below(4) == 0:
                return prov.choice(_ABSOLUTE).format(**paths)
            return prov.choice(_RELATIVE)

        return [one() for _ in range(1 + prov.below(3))] if listy else one()
    if name in ("tenant_name", "run_name", "tenant_id", "client_id", "domain", "customer_id", "subject"):
        return prov.choice(_NAMES)
    if parameter.annotation in (bool, "bool"):
        return prov.flag()
    if parameter.annotation in (int, "int"):
        return prov.choice((0, 1, 5, -1, 2**31))
    if "list" in str(parameter.annotation):
        return [prov.choice(_TEXTS) for _ in range(prov.below(3))]
    return prov.choice(_TEXTS)


def _walk_refs(result: Any, pool: list[str]) -> None:
    stack = [result]
    while stack and len(pool) < 40:
        item = stack.pop()
        if isinstance(item, dict):
            for key, value in item.items():
                if isinstance(value, str) and str(key).endswith("_ref") and value.startswith("auditex-path:"):
                    pool.append(value)
                elif isinstance(value, (dict, list)):
                    stack.append(value)
        elif isinstance(item, list):
            stack.extend(child for child in item if isinstance(child, (dict, list)) or (isinstance(child, str) and child.startswith("auditex-path:")))
            pool.extend(child for child in item if isinstance(child, str) and child.startswith("auditex-path:"))


def client_text(tool: str, exc: BaseException) -> str:
    """The error text the MCP client receives for ``exc`` (``mcp_registry.client_error_text``): the oracle reads what
    leaves the server, not the exception below the transport, which may name a file inside the root."""
    return client_error_text(tool, exc)


def _check_text(text: str, root: Path, label: str) -> None:
    for spelling in {str(root), os.path.realpath(str(root))}:
        if spelling in text:
            raise OracleFailure(f"{label} holds the sandbox path", f"{label}:root-path-leak")


_PATH_FLAGS = frozenset({"--out", "--run-dir", "--certificate-path", "--certificate-password-file", "--service-account-key",
                          "--oauth-client", "--token-cache", "--sample", "--input", "--config", "--schema-dir"})


def _check_commands(mcp: Path, root: Path) -> None:
    """Every path a recorded command carries (a path flag's value, or any absolute token) lies inside the MCP root."""
    allowed = tuple(os.path.realpath(item) for item in (str(mcp), sys.prefix, sys.base_prefix, sys.executable, str(common.REPO_ROOT)))
    for command in _commands:
        previous = ""
        for item in command:
            flag, equals, inline = item.partition("=")
            candidate = inline if equals and flag in _PATH_FLAGS else item if previous in _PATH_FLAGS or item.startswith("/") else ""
            previous = item
            if not candidate:
                continue
            real = os.path.realpath(os.path.expanduser(candidate) if candidate.startswith("~") else os.path.join(str(mcp), candidate))
            if not any(real == base or real.startswith(base + os.sep) for base in allowed):
                raise OracleFailure(f"a command names a path outside the run root: {candidate[:80]}", "command:path-outside-root")
    del _commands[:]


def TestOneInput(data: bytes) -> None:  # noqa: N802 - the name Atheris and libFuzzer expect
    if not _templates:
        setup()
    prov = common.Provider(data)
    handlers, signatures = _ctx["handlers"], _ctx["signatures"]
    with common.sandbox() as root, _as_harness():
        mcp, outside = _arrange(root)
        before = _fingerprint(outside)
        saved = os.environ.get(MCP_ROOT_ENV)
        os.environ[MCP_ROOT_ENV] = str(mcp)
        _decoy_ids.update((info.st_dev, info.st_ino) for info in
                          (item.stat() for item in [*outside.rglob("*")] if item.is_file()))
        _decoy_ids.update((info.st_dev, info.st_ino) for info in (os.stat(name) for name in _HOST_FILES if os.path.isfile(name)))
        paths = {"mcp": str(mcp), "outside": str(outside), "root": str(root)}
        pool: list[str] = []
        try:
            for _ in range(1 + prov.below(4)):
                tool = prov.choice(_ctx["names"])
                entry_paths = {n for n, p in signatures[tool].parameters.items()
                               if n in ("run_dir", "run_a", "run_b", "run_dirs", "pack_dir", "input_path", "assessment_paths",
                                        "out_dir", "sample_path", "config_path", "schema_dir", "certificate_path",
                                        "certificate_password_file", "service_account_key", "oauth_client", "token_cache",
                                        "baseline_run_dir", "current_run_dir")}
                kwargs = {name: _value(prov, name, parameter, entry_paths, pool, paths)
                          for name, parameter in signatures[tool].parameters.items()
                          if parameter.kind in (parameter.POSITIONAL_OR_KEYWORD, parameter.KEYWORD_ONLY)
                          and (parameter.default is parameter.empty or prov.below(3))}
                try:
                    result = handlers[tool](**kwargs)
                except EXPECTED as exc:
                    _check_text(client_text(tool, exc), root, f"{tool}:error")
                    continue
                finally:
                    _check_commands(mcp, root)
                    if _fingerprint(outside) != before:
                        raise OracleFailure(f"{tool} changed the decoy directory outside the run root", f"{tool}:write-outside-root")
                try:
                    text = json.dumps(result, default=None)
                except (TypeError, ValueError) as exc:
                    raise OracleFailure(f"{tool}: result does not serialise: {exc}", f"{tool}:not-serialisable") from exc
                _check_text(text, root, f"{tool}:result")
                _walk_refs(result, pool)
        finally:
            _decoy_ids.clear()
            if saved is None:
                os.environ.pop(MCP_ROOT_ENV, None)
            else:
                os.environ[MCP_ROOT_ENV] = saved
