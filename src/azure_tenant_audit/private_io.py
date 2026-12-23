"""Write local evidence to private files through admitted descriptors."""
from __future__ import annotations

import errno
import os
import stat
from collections.abc import Callable
from pathlib import Path

from .guarded_io import (
    _DIR_FLAGS,
    UnsafeRunFileError,
    _safe_directory,
    guard_session,
    open_pinned_binary,
    output_refusal,
)

PRIVATE_DIR_MODE = 0o700
PRIVATE_FILE_MODE = 0o600


class SharedOutputDirError(UnsafeRunFileError):
    """The output folder is the caller's own but its mode lets other accounts write to it."""

    def __init__(self, field: str = "output-dir", *, reason: str | None = None) -> None:
        super().__init__(field, reason=reason)
        self.args = (f"Refusing {self.field}: the output folder can be written by other accounts. Run chmod go-w on it.",)


def make_private_dirs(path: str | Path, *, mode: int = PRIVATE_DIR_MODE) -> Path:
    """Create missing directories without following symlinks; leave existing modes unchanged."""
    target = Path(path)
    refusal = None
    shared = False
    with guard_session() as context:
        current = None
        try:
            value = os.path.expanduser(os.fspath(target))
            parsed = Path(value)
            parts = parsed.parts[1:] if parsed.is_absolute() else parsed.parts
            anchor = context._root_fd if parsed.is_absolute() else context._cwd_fd
            if anchor is None:
                raise OSError("closed context")
            current = os.dup(anchor)
            for part in parts:
                if part in ("", "."):
                    continue
                try:
                    child = os.open(part, _DIR_FLAGS, dir_fd=current)
                except FileNotFoundError:
                    try:
                        os.mkdir(part, mode, dir_fd=current)
                    except FileExistsError:
                        pass
                    child = os.open(part, _DIR_FLAGS, dir_fd=current)
                os.close(current)
                current = child
            info = os.fstat(current)
            if not _safe_directory(info):
                shared = info.st_uid == os.geteuid()
                raise UnsafeRunFileError("output-dir")
        except (OSError, ValueError, TypeError) as error:
            refusal = output_refusal(error, "output-dir")
        finally:
            if current is not None:
                os.close(current)
    if shared:
        raise SharedOutputDirError() from None
    if refusal is not None:
        raise refusal from None
    return target


def _temporary_sibling(path: Path) -> Path:
    return path.with_name(f".{path.name}.{os.urandom(12).hex()}.tmp")


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        count = os.write(fd, view)
        if count <= 0:
            raise OSError("short write")
        view = view[count:]


def _unlink_opened(fd: int, name: str, parent: int) -> None:
    """Remove ``name`` from ``parent`` while it still names the open file ``fd``."""
    try:
        opened, current = os.fstat(fd), os.stat(name, dir_fd=parent, follow_symlinks=False)
        if (opened.st_dev, opened.st_ino) == (current.st_dev, current.st_ino):
            os.unlink(name, dir_fd=parent)
    except OSError:
        pass


def _write_private(path: str | Path, emit: Callable[[int], None], *, no_clobber: bool = False) -> Path:
    target = Path(path)
    make_private_dirs(target.parent)
    temporary = _temporary_sibling(target)
    refusal = None
    parent = None
    fd = None
    created = False
    with guard_session() as context:
        try:
            with context._lock:
                context.discover_run(target)
                parent, name = context._parent(target)
                if not _safe_directory(os.fstat(parent)) or temporary.parent != target.parent:
                    raise UnsafeRunFileError("output")
                temp_name = temporary.name
                flags = (os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
                         | getattr(os, "O_CLOEXEC", 0))
                fd = os.open(temp_name, flags, PRIVATE_FILE_MODE, dir_fd=parent)
                created = True
                context._check_file(os.fstat(fd), "output", None)
                os.fchmod(fd, PRIVATE_FILE_MODE)
                emit(fd)
                context._check_file(os.fstat(fd), "output", None)
                if no_clobber:
                    try:
                        os.link(temp_name, name, src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False)
                    except OSError as error:
                        if error.errno not in {errno.EPERM, errno.ENOTSUP, errno.EXDEV, errno.EOPNOTSUPP}:
                            raise
                        # Exclusive creation refuses a racing file, but exposes the copy in progress.
                        destination = os.open(name, flags, PRIVATE_FILE_MODE, dir_fd=parent)
                        try:
                            context._check_file(os.fstat(destination), "output", None)
                            os.fchmod(destination, PRIVATE_FILE_MODE)
                            os.lseek(fd, 0, os.SEEK_SET)
                            while data := os.read(fd, 1024 * 1024):
                                _write_all(destination, data)
                            context._check_file(os.fstat(destination), "output", None)
                        except BaseException:
                            # A copy that was cut short must not stay under the final name.
                            _unlink_opened(destination, name, parent)
                            raise
                        finally:
                            os.close(destination)
                    os.unlink(temp_name, dir_fd=parent)
                    created = False
                else:
                    existing = None
                    try:
                        existing = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0), dir_fd=parent)
                    except FileNotFoundError:
                        pass
                    if existing is not None:
                        try:
                            context._check_file(os.fstat(existing), "output", None)
                        finally:
                            os.close(existing)
                    os.replace(temp_name, name, src_dir_fd=parent, dst_dir_fd=parent)
                    created = False
                context._pinned.pop(context._absolute(target), None)
                if name == "run-manifest.json" and context._absolute(target.parent) in context._runs:
                    context.refresh_run(target.parent)
        except FileExistsError as error:
            if no_clobber:
                raise
            refusal = output_refusal(error, "output")
        except (OSError, ValueError, TypeError) as error:
            refusal = output_refusal(error, "output")
        finally:
            if fd is not None:
                os.close(fd)
            if created and parent is not None:
                try:
                    os.unlink(temporary.name, dir_fd=parent)
                except OSError:
                    pass
            if parent is not None:
                os.close(parent)
    if refusal is not None:
        raise refusal from None
    return target


def write_private_bytes(path: str | Path, data: bytes, *, no_clobber: bool = False) -> Path:
    """Write privately; no-clobber publication can be non-atomic without hard links."""
    return _write_private(path, lambda fd: _write_all(fd, data), no_clobber=no_clobber)


def write_private_text(path: str | Path, content: str, *, encoding: str = "utf-8", no_clobber: bool = False) -> Path:
    return write_private_bytes(path, content.encode(encoding), no_clobber=no_clobber)


def copy_private_file(source: str | Path, destination: str | Path) -> Path:
    """Copy only the admitted source descriptor to an admitted destination."""
    with guard_session() as context, open_pinned_binary(source, field="input", context=context) as reader:
        def emit(fd: int) -> None:
            while data := reader.read(1024 * 1024):
                _write_all(fd, data)
        return _write_private(destination, emit)


def harden_tree(root: str | Path) -> None:
    """Restrict admitted paths below ``root`` without following links."""
    from .guarded_io import open_guarded_file

    base = Path(root)
    with guard_session() as context:
        for current, directories, files in os.walk(base, followlinks=False):
            for name in (".", *directories):
                target = Path(current) / name if name != "." else Path(current)
                if target.is_symlink():
                    continue
                descriptor = context._directory(target)
                try:
                    if not _safe_directory(os.fstat(descriptor)):
                        raise UnsafeRunFileError("output-dir")
                    if stat.S_IMODE(os.fstat(descriptor).st_mode) != PRIVATE_DIR_MODE:
                        os.fchmod(descriptor, PRIVATE_DIR_MODE)
                finally:
                    os.close(descriptor)
            for name in files:
                target = Path(current) / name
                if target.is_symlink():
                    continue
                with open_guarded_file(target, field="output", context=context) as descriptor:
                    if stat.S_IMODE(os.fstat(descriptor).st_mode) != PRIVATE_FILE_MODE:
                        os.fchmod(descriptor, PRIVATE_FILE_MODE)
                        context._pinned.pop(context._absolute(target), None)
