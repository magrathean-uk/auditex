from __future__ import annotations

import importlib
import inspect
import sys
from contextlib import contextmanager
from pathlib import Path
from types import ModuleType

import pytest
from lab_test_support import load_lab_script

ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = ROOT.parent
CANONICAL_RUNTIME_ROOT = REPO_ROOT / "src" / "azure_tenant_audit"


@contextmanager
def _bootstrap_runtime_imports():
    path = sys.path
    original_paths = path[:]
    original_modules = {name: module for name, module in sys.modules.items() if name == "azure_tenant_audit" or name.startswith("azure_tenant_audit.")}
    for name in list(original_modules):
        sys.modules.pop(name, None)
    sys.path.insert(0, str(ROOT))
    try:
        yield
    finally:
        path[:] = original_paths
        sys.path = path
        for name in list(sys.modules):
            if name == "azure_tenant_audit" or name.startswith("azure_tenant_audit."):
                sys.modules.pop(name, None)
        sys.modules.update(original_modules)


def _assert_loaded_from_canonical(obj, expected_relative_path: str) -> None:
    source = inspect.getsourcefile(obj)
    assert source is not None
    assert Path(source) == CANONICAL_RUNTIME_ROOT / expected_relative_path


def test_bootstrap_imports_forward_to_canonical_runtime():
    with _bootstrap_runtime_imports():
        cli = importlib.import_module("azure_tenant_audit.cli")
        output = importlib.import_module("azure_tenant_audit.output")
        normalize = importlib.import_module("azure_tenant_audit.normalize")
        identity = importlib.import_module("azure_tenant_audit.collectors.identity")
        adapters = importlib.import_module("azure_tenant_audit.adapters")

        _assert_loaded_from_canonical(cli.build_parser, "cli.py")
        _assert_loaded_from_canonical(output.AuditWriter, "output.py")
        _assert_loaded_from_canonical(normalize.build_normalized_snapshot, "normalize.py")
        _assert_loaded_from_canonical(identity.IdentityCollector, "collectors/identity.py")
        _assert_loaded_from_canonical(adapters.get_adapter, "adapters/__init__.py")


def test_forwarders_restore_existing_path_entries_and_modules_after_failure(monkeypatch):
    path = [str(ROOT), *sys.path, str(ROOT)]
    original_paths = path[:]
    monkeypatch.setattr(sys, "path", path)
    name = "azure_tenant_audit.fixture_scope"
    original = ModuleType(name)
    monkeypatch.setitem(sys.modules, name, original)

    with pytest.raises(ValueError, match="fixture failure"), _bootstrap_runtime_imports():
        assert name not in sys.modules
        sys.modules[name] = ModuleType(name)
        raise ValueError("fixture failure")

    assert sys.path is path and sys.path == original_paths
    assert sys.modules[name] is original


@pytest.mark.parametrize("fails", [False, True])
def test_lab_script_loader_restores_module_aliases_and_path(tmp_path, monkeypatch, fails):
    script = tmp_path / "sample.py"
    name = "lab_test_script_sample"
    original = ModuleType(name)
    monkeypatch.setitem(sys.modules, name, original)
    path = sys.path
    original_paths = path[:]
    script.write_text("import sys\nsys.path.insert(0, 'constructed-fixture-path')\n")
    if fails:
        script.write_text(script.read_text() + "raise ValueError('fixture failure')\n")
        with pytest.raises(ValueError, match="fixture failure"):
            load_lab_script(script)
    else:
        assert load_lab_script(script) is not original
    assert sys.path is path and sys.path == original_paths
    assert sys.modules[name] is original
