from __future__ import annotations

import json
import os
import sys
import sysconfig
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from .shipped_content import SHIPPED_CONTENT_AREAS, shipped_directories

RESOURCE_ROOT_ENV = "AUDITEX_RESOURCE_ROOT"


def path_exists(path: Path) -> bool:
    """``Path.exists`` that reads a name the file system refuses to look up (over NAME_MAX, a NUL) as absent: on
    CPython 3.11 to 3.13 ``exists`` raises ``OSError`` (ENAMETOOLONG) for it (M18-T03c)."""
    try:
        return path.exists()
    except (OSError, ValueError):
        return False


def _is_dir(path: Path) -> bool:
    try:
        return path.is_dir()
    except (OSError, ValueError):
        return False


@dataclass(frozen=True)
class ResourceAdapter:
    name: str
    root: Path

    def resolve(self, path: str | Path) -> Path | None:
        candidate = self.root / Path(path)
        if path_exists(candidate):
            return candidate
        return None

    def list_files(self, directory: str | Path, pattern: str = "*") -> list[Path]:
        root = self.resolve(directory)
        if root is None or not _is_dir(root):
            return []
        return sorted(path for path in root.glob(pattern) if path.is_file())


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _looks_like_dev_root(root: Path) -> bool:
    """Only this package's own source checkout is a dev root: the engine must be imported from its src tree."""
    try:
        own_tree = (root / "src" / "azure_tenant_audit" / "resources.py").resolve() == Path(__file__).resolve()
    except OSError:
        return False
    return own_tree and (root / "pyproject.toml").is_file() and any(
        (root / directory).exists() for directory in shipped_directories()
    )


def _looks_like_installed_root(root: Path) -> bool:
    return any((root / directory).exists() for directory in shipped_directories())


def _unique_paths(paths: list[Path]) -> list[Path]:
    unique: list[Path] = []
    seen: set[str] = set()
    for path in paths:
        expanded = path.expanduser()
        key = str(expanded.resolve() if expanded.exists() else expanded)
        if key not in seen:
            seen.add(key)
            unique.append(expanded)
    return unique


def _resource_adapters() -> Iterator[ResourceAdapter]:
    """The roots that can hold a resource, best first. Each is looked for only when the ones before it did not serve:
    the first one nearly always does, and a look at the others costs more than reading the file."""
    configured = os.environ.get(RESOURCE_ROOT_ENV)
    if configured:
        yield ResourceAdapter("env", Path(configured).expanduser())

    # The working directory never supplies resources: a foreign or older checkout above it would
    # silently replace shipped configs and rule catalogues. Overrides go through the env root.
    repo_root = _repo_root()
    if _looks_like_dev_root(repo_root):
        yield ResourceAdapter("dev", repo_root)

    installed_candidates: list[Path] = []
    data_path = sysconfig.get_paths().get("data")
    if data_path:
        installed_candidates.append(Path(data_path) / "auditex")
    installed_candidates.extend([Path(sys.prefix) / "auditex", Path(sys.base_prefix) / "auditex"])
    for root in _unique_paths(installed_candidates):
        if _looks_like_installed_root(root):
            yield ResourceAdapter("installed", root)


def resolve_resource_path(path: str | Path) -> Path:
    target = Path(path).expanduser()
    if target.is_absolute():
        return target

    for adapter in _resource_adapters():
        candidate = adapter.resolve(target)
        if candidate is not None:
            return candidate

    # Not a resource any root holds: an operator's own relative path (a sample, a config) means the cwd. A path
    # shaped like shipped content never does, so a wheel missing a shipped file cannot pick up a same-named file,
    # and neither does a shipped directory or a parent of one, so a wheel missing a whole directory cannot list one.
    in_cwd = Path.cwd() / target
    if not _matches_shipped_pattern(target) and not _is_shipped_directory(target) and path_exists(in_cwd):
        return in_cwd
    return _repo_root() / target


def _full_match(relative: Path, pattern: str) -> bool:
    """Match the whole root-relative path; Path.match alone matches from the right, so x/configs/a.json would pass."""
    return len(relative.parts) == len(PurePosixPath(pattern).parts) and relative.match(pattern)


def _matches_shipped_pattern(relative: Path) -> bool:
    return ".." not in relative.parts and any(
        _full_match(relative, pattern) for area in SHIPPED_CONTENT_AREAS for pattern in area.package_patterns
    )


def _is_shipped_directory(relative: Path) -> bool:
    """A shipped directory itself, or a parent of one (skills holds skills/auditex-operator)."""
    parts = PurePosixPath(relative.as_posix()).parts
    return bool(parts) and any(PurePosixPath(directory).parts[: len(parts)] == parts for directory in shipped_directories())


def _selected_resource(path: str | Path, *, default: str) -> tuple[Path, bool, bool]:
    """The file a selected input is read from, whether the CLI guard pinned it and whether it is shipped content."""
    from .guarded_io import current_context

    context = current_context()
    if context is not None and context._absolute(path) in context._pinned:
        # The operator selected this file and the CLI guard admitted it at its own path: read exactly that file, even
        # when it is shaped like shipped content, which resolve_resource_path would send to the resource roots.
        return Path(context._absolute(path)), True, False
    if str(path) == default or is_shipped_resource(path):
        return resolve_resource_path(path), False, True
    return resolve_resource_path(path), False, False


def read_selected_resource(path: str | Path, *, default: str, field: str) -> bytes:
    """Keep the shipped default route; admit explicit alternate local inputs."""
    from .guarded_io import read_guarded_bytes

    target, pinned, shipped = _selected_resource(path, default=default)
    if pinned:
        return read_guarded_bytes(path, field=field)
    if shipped:
        return target.read_bytes()
    return read_guarded_bytes(target, field=field)


def selected_resource_record(path: str | Path, *, default: str) -> dict[str, str]:
    """How a run log names the input ``read_selected_resource`` reads, with no workstation path: shipped content by its
    path inside the package, an operator's file by the relative path they gave (an absolute one by its file name)."""
    target, _pinned, shipped = _selected_resource(path, default=default)
    if shipped:
        for adapter in _resource_adapters():
            try:
                return {"sample": target.relative_to(adapter.root).as_posix(), "sample_source": "shipped"}
            except ValueError:
                continue
        return {"sample": target.name, "sample_source": "shipped"}
    given = Path(path).expanduser()
    label = given.as_posix() if not given.is_absolute() and ".." not in given.parts else target.name
    return {"sample": label, "sample_source": "operator"}


def is_shipped_resource(path: str | Path) -> bool:
    """Whether a lexical path belongs to a shipped-content area of a resource root."""
    target = Path(path).expanduser()
    for adapter in _resource_adapters():
        if not target.is_absolute() and adapter.resolve(target) is None:
            continue  # a relative path counts only when this root holds it, never a same-named cwd file
        try:
            relative = target.relative_to(adapter.root) if target.is_absolute() else target
        except ValueError:
            continue
        if _matches_shipped_pattern(relative):
            return True
    return False


def open_text_resource(path: str | Path) -> str:
    return resolve_resource_path(path).read_text(encoding="utf-8")


def load_json_resource(path: str | Path, *, default: Any) -> Any:
    target = resolve_resource_path(path)
    try:
        return json.loads(target.read_text(encoding="utf-8"))
    except (FileNotFoundError, OSError, json.JSONDecodeError, ValueError):
        return default


def list_resource_files(directory: str | Path, pattern: str = "*") -> list[Path]:
    for adapter in _resource_adapters():
        files = adapter.list_files(directory, pattern)
        if files:
            return files
    root = resolve_resource_path(directory)
    if _is_dir(root):
        return sorted(path for path in root.glob(pattern) if path.is_file())
    return []


def shipped_resource_manifest() -> dict[str, Any]:
    resources: list[str] = []
    for area in SHIPPED_CONTENT_AREAS:
        for pattern in area.package_patterns:
            directory, _, file_pattern = pattern.rpartition("/")
            for path in list_resource_files(directory or ".", file_pattern or "*"):
                resources.append(f"{directory}/{path.name}" if directory else path.name)
    return {
        "areas": [area.directory for area in SHIPPED_CONTENT_AREAS],
        "resources": sorted(dict.fromkeys(resources)),
    }
