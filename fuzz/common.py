"""Shared helpers for the fuzz harnesses: path bootstrap, sandbox guards, byte provider and JSON tree mutation.

Nothing here needs Atheris. The guards are an audit hook that stays inert until a harness arms it, so importing
this module (a unit test, say) never changes how other code behaves.
"""
from __future__ import annotations

import atexit
import contextlib
import copy
import json
import os
import shutil
import sys
import tempfile
from collections.abc import Iterator, Sequence
from datetime import UTC, datetime, time
from pathlib import Path
from typing import Any

FUZZ_DIR = Path(__file__).resolve().parent
REPO_ROOT = FUZZ_DIR.parent
SRC = REPO_ROOT / "src"
SCRIPTS = REPO_ROOT / "scripts"
AS_OF = "2026-11-11"
# What the command line makes of `--as-of AS_OF` (`azure_tenant_audit.cli.parse_as_of`): noon UTC. The direct targets use it
# too, so a date-derived value reads the same in them as in an offline replay.
AS_OF_INSTANT = datetime.combine(datetime.fromisoformat(AS_OF), time(12), tzinfo=UTC)

_TEMP_ROOT: Path | None = None


def bootstrap() -> None:
    """Put src/ and scripts/ on the path and redirect every auth or secret path to a throwaway directory.

    Mirrors tests/conftest.py: a harness must never read or write the operator's real auth files.
    """
    for entry in (str(SRC), str(REPO_ROOT)):
        if entry not in sys.path:
            sys.path.insert(0, entry)
    if str(SCRIPTS) not in sys.path:
        sys.path.append(str(SCRIPTS))
    if _TEMP_ROOT is None:
        environment = template_dir("env")
        os.environ["AUDITEX_LOCAL_AUTH_ENV"] = str(environment / "m365-auth.env")
        os.environ["AUDITEX_M365_HOME"] = str(environment / "m365-home")
        os.environ["AUDITEX_MODEL_DIR"] = str(environment / "model-cache")
        os.environ.pop("AUDITEX_ENABLE_RESPONSE", None)


def template_dir(label: str) -> Path:
    """A new private directory (mode 0700) for what a process keeps between inputs: templates and the environment.

    All of them sit in one root per process, removed at exit. A worker that is killed, or that Atheris ends, never gets
    there: `fuzz/run.py` puts a worker's root inside a directory of its own and removes that.
    """
    global _TEMP_ROOT
    if _TEMP_ROOT is None:
        _TEMP_ROOT = Path(tempfile.mkdtemp(prefix="auditex-fuzz-keep-", dir=os.environ.get("AUDITEX_FUZZ_TMP") or None)).resolve()
        atexit.register(shutil.rmtree, _TEMP_ROOT, ignore_errors=True)
    return Path(tempfile.mkdtemp(prefix=f"{label}-", dir=_TEMP_ROOT))


# ----------------------------------------------------------------------------------------------------------- guards


class SandboxViolation(BaseException):
    """A network, process or out-of-sandbox write attempt. BaseException so a broad `except Exception` cannot hide it."""


class FuzzTimeout(BaseException):
    """The fallback engine's per-input time limit (a hang)."""


_WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_TRUNC
_NETWORK_EVENTS = frozenset({"socket.connect", "socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyaddr",
                             "socket.sendto", "socket.sendmsg"})
_PROCESS_EVENTS = frozenset({"subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.spawn", "os.fork",
                             "os.forkpty"})
# event -> (positions of the argument(s) that are written to, the matching dir_fd positions); the rest are read sources
_PATH_EVENTS: dict[str, tuple[tuple[int, ...], tuple[int | None, ...]]] = {
    "os.remove": ((0,), (1,)), "os.rmdir": ((0,), (1,)), "os.mkdir": ((0,), (2,)), "os.truncate": ((0,), (None,)),
    "os.chmod": ((0,), (3,)), "os.chown": ((0,), (4,)), "os.utime": ((0,), (3,)), "os.mkfifo": ((0,), (2,)),
    "os.mknod": ((0,), (3,)), "os.rename": ((0, 1), (2, 3)), "os.link": ((1,), (3,)), "os.symlink": ((1,), (2,)),
    "shutil.rmtree": ((0,), (1,)), "shutil.copyfile": ((1,), (None,)), "shutil.copymode": ((1,), (None,)),
    "shutil.copystat": ((1,), (None,)), "shutil.copytree": ((1,), (None,)), "shutil.move": ((0, 1), (None, None)),
    "shutil.unpack_archive": ((1,), (None,)),
}

_roots: list[str] | None = None
_violations: list[str] = []
_hook_installed = False


def _fd_path(descriptor: Any) -> str | None:
    """The directory a descriptor names (Linux /proc, macOS F_GETPATH), or None when it cannot be told."""
    if not isinstance(descriptor, int) or descriptor < 0:
        return None
    try:
        return os.readlink(f"/proc/self/fd/{descriptor}")
    except OSError:
        pass
    try:
        import fcntl

        raw = fcntl.fcntl(descriptor, fcntl.F_GETPATH, b"\0" * 1024)  # type: ignore[attr-defined]
        return os.fsdecode(raw.split(b"\0", 1)[0])
    except (ImportError, AttributeError, OSError):
        return None


def _real(path: Any, dir_fd: Any = None) -> str | None:
    """The resolved path an event names. A relative path is read against `dir_fd` when given, else the working directory."""
    if isinstance(path, bytes):
        path = os.fsdecode(path)
    if isinstance(path, os.PathLike):
        path = os.fspath(path)
    if not isinstance(path, str):
        return None
    if dir_fd is not None and dir_fd != -1 and not os.path.isabs(path):
        base = _fd_path(dir_fd)
        if base is None:
            return None
        path = os.path.join(base, path)
    return os.path.realpath(path)


def _inside(path: str) -> bool:
    if path == os.devnull:
        return True
    return any(path == root or path.startswith(root + os.sep) for root in _roots or ())


def _violate(message: str) -> None:
    _violations.append(message)
    raise SandboxViolation(message)


def _hook(event: str, args: tuple[Any, ...]) -> None:
    if _roots is None:
        return
    if event == "open":
        flags = args[2] if len(args) > 2 and isinstance(args[2], int) else 0
        if flags & _WRITE_FLAGS:
            real = _real(args[0])
            if real is not None and not _inside(real):
                _violate(f"write outside the sandbox: open {real} flags={flags:#x}")
    elif event in _PATH_EVENTS:
        positions, fd_positions = _PATH_EVENTS[event]
        for position, fd_position in zip(positions, fd_positions, strict=True):
            if position < len(args):
                dir_fd = args[fd_position] if fd_position is not None and fd_position < len(args) else None
                real = _real(args[position], dir_fd)
                if real is None or _inside(real):
                    continue
                if event == "os.mkdir" and os.path.lexists(real):
                    continue  # the walk down to a deeper directory names every existing parent; nothing is created
                _violate(f"write outside the sandbox: {event} {real}")
    elif event == "sqlite3.connect":
        database = args[0] if args else None
        text = os.fsdecode(database) if isinstance(database, bytes) else database
        if isinstance(text, str) and text != ":memory:" and "mode=ro" not in text and "mode=memory" not in text:
            real = _real(text[len("file:"):].split("?", 1)[0] if text.startswith("file:") else text)
            if real is not None and not _inside(real):
                _violate(f"write outside the sandbox: sqlite3.connect {real}")
    elif event in _NETWORK_EVENTS:
        _violate(f"network attempt: {event} {args[1:2]!r}")
    elif event in _PROCESS_EVENTS:
        _violate(f"process attempt: {event}")


def _network_stub(*_args: Any, **_kwargs: Any) -> Any:
    _violate("network attempt: HTTP client call")


def _install_hook() -> None:
    global _hook_installed
    if not _hook_installed:
        sys.addaudithook(_hook)
        _hook_installed = True


def acknowledge() -> None:
    """Forget recorded violations (only for tests of the guards themselves, which provoke them on purpose)."""
    _violations.clear()


@contextlib.contextmanager
def guarded(writable: Sequence[Path | str] = ()) -> Iterator[None]:
    """Arm the guards: any network or process attempt, and any write outside `writable`, raises SandboxViolation."""
    global _roots
    import http.client
    import urllib.request

    _install_hook()
    _violations.clear()
    saved_bytecode = sys.dont_write_bytecode
    sys.dont_write_bytecode = True  # a first import inside the guard must not write a .pyc
    # The audit hook is the net; the client patches (undone on exit) name the likely culprits in the crash text.
    patched = ((http.client.HTTPConnection, "connect"), (http.client.HTTPSConnection, "connect"),
               (urllib.request.OpenerDirector, "open"))
    originals = [(owner, name, owner.__dict__.get(name)) for owner, name in patched]
    for owner, name in patched:
        setattr(owner, name, _network_stub)
    _roots = [os.path.realpath(str(root)) for root in writable]
    try:
        yield
    finally:
        _roots = None
        for owner, name, original in originals:
            if original is None:
                delattr(owner, name)
            else:
                setattr(owner, name, original)
        sys.dont_write_bytecode = saved_bytecode
    if _violations:
        raise SandboxViolation("; ".join(_violations))


@contextlib.contextmanager
def sandbox(prefix: str = "auditex-fuzz-") -> Iterator[Path]:
    """A private temporary directory (mode 0700) that is the only place the guarded code may write."""
    root = Path(tempfile.mkdtemp(prefix=prefix, dir=os.environ.get("AUDITEX_FUZZ_TMP") or None)).resolve()
    saved = tempfile.tempdir
    previous_cwd = os.getcwd()
    tempfile.tempdir = str(root)
    os.chdir(root)  # a relative path (or one read against a directory descriptor) then lands inside the sandbox
    try:
        with guarded([root]):
            yield root
    finally:
        os.chdir(previous_cwd)
        tempfile.tempdir = saved
        shutil.rmtree(root, ignore_errors=True)


# ------------------------------------------------------------------------------------------------------ byte provider


class Provider:
    """Consumes the fuzz input as a stream of small choices; reads past the end give zeros (never raises)."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    def byte(self) -> int:
        if self.pos >= len(self.data):
            return 0
        value = self.data[self.pos]
        self.pos += 1
        return value

    def below(self, bound: int) -> int:
        """An integer in [0, bound)."""
        if bound <= 1:
            return 0
        value = 0
        for _ in range(max(1, (bound.bit_length() + 7) // 8)):
            value = (value << 8) | self.byte()
        return value % bound

    def flag(self) -> bool:
        return bool(self.byte() & 1)

    def choice(self, items: Sequence[Any]) -> Any:
        return items[self.below(len(items))]

    def take(self, count: int) -> bytes:
        chunk = self.data[self.pos:self.pos + count]
        self.pos += len(chunk)
        return chunk


# --------------------------------------------------------------------------------------------------- JSON tree mutation

_SCALARS: tuple[Any, ...] = (
    None, True, False, "", " ", "0", "true", "null", 0, -1, 1, 2**31, 2**63, 10**30, 0.5, -0.0, 1e308,
    float("nan"), float("inf"), "A" * 300, "\u0000", "\ud800", "\u202e", "\u00e9", "2026-13-45T99:99:99Z",
    "0001-01-01T00:00:00Z", "9999-12-31T23:59:59Z", "\\\\host\\share", "../../etc/passwd", "a@b", "@", "*",
    [], {}, [None], [[]], [{}], {"": None}, {"value": None}, {"value": "x"}, {"value": []}, {"value": [None]},
    {"error": "x"}, {"error": None}, {"value": [], "@odata.nextLink": "https://example.invalid/next"},
)


def clone(document: Any) -> Any:
    return copy.deepcopy(document)


def _children(node: Any) -> list[Any]:
    if isinstance(node, dict):
        return list(node.keys())
    if isinstance(node, list):
        return list(range(len(node)))
    return []


def _descend(root: Any, prov: Provider) -> tuple[Any, Any] | None:
    """A random (container, key) inside `root`, or None when the root has no children."""
    node = root
    parent: tuple[Any, Any] | None = None
    for _ in range(64):
        keys = _children(node)
        if not keys:
            break
        key = prov.choice(keys)
        parent = (node, key)
        child = node[key]
        if not _children(child) or not prov.flag():
            break
        node = child
    return parent


def mutate_tree(document: Any, prov: Provider, edits: int) -> Any:
    """Apply `edits` structure-aware edits (type swaps, nulls, deletions, duplicates, wrappers) in place."""
    for _ in range(edits):
        spot = _descend(document, prov)
        if spot is None:
            return document
        container, key = spot
        op = prov.below(10)
        if op in (0, 1, 2):
            container[key] = clone(prov.choice(_SCALARS))
        elif op == 3:
            if isinstance(container, dict):
                del container[key]
            else:
                container.pop(key)
        elif op == 4:
            value = container[key]
            if isinstance(container, list):
                container.append(clone(value))
            else:
                container[f"{key}_dup"] = clone(value)
        elif op == 5:
            value = container[key]
            container[key] = [value] if isinstance(value, dict) else {"value": value}
        elif op == 6:
            other = _descend(document, prov)
            if other is not None:
                container[key] = clone(other[0][other[1]])
        elif op == 7:
            value = container[key]
            if isinstance(value, list):
                container[key] = value[:prov.below(len(value) + 1)]
            elif isinstance(value, dict):
                container[key] = {k: value[k] for k in list(value)[:prov.below(len(value) + 1)]}
            else:
                container[key] = None
        elif op == 8:
            value = container[key]
            for _ in range(1 + prov.below(40)):
                value = [value]
            container[key] = value
        else:
            value = container[key]
            if isinstance(value, str):
                container[key] = value[:prov.below(len(value) + 1)] + prov.choice(("", "\u0000", "\ud800", "\u202e", " "))
            elif isinstance(value, bool) or value is None:
                container[key] = not value if isinstance(value, bool) else 0
            elif isinstance(value, int):
                container[key] = value + prov.choice((-1, 1, -(2**63), 2**63, 0))
            else:
                container[key] = None
    return document


def decode_document(data: bytes, bases: Sequence[dict[str, Any]]) -> dict[str, Any] | None:
    """Turn fuzz bytes into a sample document.

    Input starting with `{` is read as JSON directly (the shape the seed files and byte-level mutation use); anything else
    selects a seed document and drives structure-aware edits. None means the input is not a usable object.
    """
    if data[:1] == b"{":
        try:
            parsed = json.loads(data)
        except (ValueError, RecursionError):
            return None
        return parsed if isinstance(parsed, dict) else None
    prov = Provider(data)
    document = clone(bases[prov.below(len(bases))])
    return mutate_tree(document, prov, 1 + prov.below(8))


def collector_payloads(sample: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """What the replay path hands the normaliser: every object-valued top-level key except `_fixture_provenance`."""
    return {str(key): value for key, value in sample.items() if key != "_fixture_provenance" and isinstance(value, dict)}
