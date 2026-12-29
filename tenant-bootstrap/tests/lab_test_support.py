from __future__ import annotations

import importlib.util
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from types import ModuleType

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
_SCRIPT_NAMES = {path.stem.replace("-", "_") for path in SCRIPTS.glob("*.py")}

EXPECTED_SEED_EDGES = (
    ("group-direct-members", "members", "user-01"),
    ("group-direct-members", "members", "user-02"),
    ("group-nested-inner", "members", "user-03"),
    ("group-nested-inner", "members", "user-04"),
    ("group-nested-outer", "members", "group-nested-inner"),
    ("group-direct-members", "owners", "user-02"),
    ("app-owned", "owners", "user-01"),
)


def _lab_module(name: str) -> bool:
    return name in _SCRIPT_NAMES or name.startswith(("lab_test_script_", "tenant_bootstrap_dynamic_"))


@contextmanager
def scoped_lab_imports() -> Iterator[None]:
    """Restore path order and any lab script aliases, including nested dynamic loads."""
    path = sys.path
    original_paths = path[:]
    original_modules = {name: module for name, module in sys.modules.items() if _lab_module(name)}
    try:
        yield
    finally:
        path[:] = original_paths
        sys.path = path
        for name in list(sys.modules):
            if _lab_module(name) and name not in original_modules:
                del sys.modules[name]
        sys.modules.update(original_modules)


def load_lab_script(path: Path | str) -> ModuleType:
    if isinstance(path, str):
        path = SCRIPTS / path
    name = "lab_test_script_" + path.stem.replace("-", "_")
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    with scoped_lab_imports():
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return module
