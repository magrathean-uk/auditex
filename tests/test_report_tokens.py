"""One token source for the HTML report and the explorer (W16).

``src/auditex/report_assets/magra-v1.json`` holds every raw design value once; the committed
``magra-v1.css`` is its deterministic derivation, and both pages embed that derivation.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import tomllib
from importlib import resources
from pathlib import Path

import pytest

from auditex import report_tokens
from auditex.explorer import build_explorer_bundle, render_explorer_html
from auditex.reporting import render_report
from azure_tenant_audit.cli import run_offline

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "generate-report-tokens.py"
ASSETS = ROOT / "src" / "auditex" / "report_assets"
SAMPLE = ROOT / "examples" / "sample_audit_bundle" / "known_bad_result.json"
@pytest.mark.parametrize(
    ("color", "message"),
    [
        ({"bg": {"light": "{missing}", "dark": "#000000"}}, "unknown token reference {missing}"),
        ({"bg": {"light": "#ffffff"}}, "bg needs a light and a dark value"),
        ({"bg": "red; } body { background: url(x)"}, "bg has a value CSS would not keep inside one declaration"),
        ({"Bad Name": "#ffffff"}, "token name 'Bad Name' is not lower-case kebab"),
    ],
)
def test_derivation_refuses_malformed_input(color: dict, message: str) -> None:
    tokens = {"name": "magra-v1", "version": 1, "source": {}, "color": color, "tokens": {}}

    with pytest.raises(ValueError, match=re.escape(message)):
        report_tokens.derive_css(tokens)


def test_regeneration_is_unchanged_and_check_reports_one_digest(tmp_path: Path) -> None:
    committed = (ASSETS / "magra-v1.css").read_text(encoding="utf-8")
    assert report_tokens.derive_css(json.loads((ASSETS / "magra-v1.json").read_text(encoding="utf-8"))) == committed

    first = subprocess.run([sys.executable, str(SCRIPT), "--check"], capture_output=True, text=True, check=False)
    second = subprocess.run([sys.executable, str(SCRIPT), "--check"], capture_output=True, text=True, check=False)
    assert first.returncode == 0, first.stderr
    assert first.stdout == second.stdout
    assert re.fullmatch(r"src/auditex/report_assets/magra-v1\.css sha256 [0-9a-f]{64} unchanged\n", first.stdout)


def test_check_fails_on_a_stale_derivation_and_regeneration_repairs_it(tmp_path: Path) -> None:
    tokens = tmp_path / "magra-v1.json"
    output = tmp_path / "magra-v1.css"
    shutil.copy(ASSETS / "magra-v1.json", tokens)
    output.write_text(":root { --bg: #000000; }\n", encoding="utf-8")
    args = [sys.executable, str(SCRIPT), "--tokens", str(tokens), "--output", str(output)]

    stale = subprocess.run([*args, "--check"], capture_output=True, text=True, check=False)
    assert stale.returncode == 1
    assert "stale" in stale.stdout

    written = subprocess.run(args, capture_output=True, text=True, check=False)
    assert written.returncode == 0, written.stderr
    assert output.read_text(encoding="utf-8") == (ASSETS / "magra-v1.css").read_text(encoding="utf-8")
    assert subprocess.run([*args, "--check"], capture_output=True, text=True, check=False).returncode == 0


def _html_report(tmp_path: Path) -> str:
    assert run_offline(SAMPLE, tmp_path, "demo", "tokens") == 0
    result = render_report(run_dir=str(tmp_path / "demo-tokens"), format_name="html", profile="local")
    return Path(result["output_path"]).read_text(encoding="utf-8")


def test_html_report_and_explorer_embed_the_same_derived_tokens(tmp_path: Path) -> None:
    derived = (ASSETS / "magra-v1.css").read_text(encoding="utf-8")
    report = _html_report(tmp_path)
    explorer = render_explorer_html(build_explorer_bundle(tmp_path / "demo-tokens"))

    for page in (report, explorer):
        assert page.count(derived) == 1
        assert "--bg: #ffffff;" in page and "--bg: #151922;" in page


def test_html_report_needs_no_network_for_style_or_fonts(tmp_path: Path) -> None:
    report = _html_report(tmp_path)
    head = report.split("</head>", 1)[0]

    assert "<link" not in head
    assert "@import" not in report
    assert "@font-face" not in report
    assert not re.search(r"url\(\s*['\"]?(?:https?:)?//", report, re.I)


def test_token_assets_ship_as_package_data_in_both_registries() -> None:
    from azure_tenant_audit.shipped_content import package_data_manifest

    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    declared = pyproject["tool"]["setuptools"]["package-data"]

    assert declared == package_data_manifest()
    assert "report_assets/magra-v1.json" in declared["auditex"]
    assert "report_assets/magra-v1.css" in declared["auditex"]
    assert "report_assets/report.css" in declared["auditex"]
    for name in ("magra-v1.json", "magra-v1.css", "report.css"):
        assert resources.files("auditex").joinpath("report_assets", name).read_text(encoding="utf-8").strip(), name
