from __future__ import annotations

import importlib.util
import json
import runpy
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parent.parent
HARNESS = ROOT / "benchmarks" / "html_peak.py"
def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(HARNESS), *args], capture_output=True, text=True, timeout=300, check=False
    )


@pytest.fixture
def harness(monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    """The harness in this process, with a render that reports the peak in ``harness.peak``."""
    spec = importlib.util.spec_from_file_location("html_peak_under_test", HARNESS)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.peak = 1

    def render(run_dir: Path, work_dir: Path, profile: str) -> tuple[int, Path]:
        report = work_dir / "report.html"
        report.write_text("<p>report</p>", encoding="utf-8")
        return module.peak, report

    monkeypatch.setattr(module, "render_child", render)
    return module


WORKLOAD = ("--records", "4", "--profile", "shareable")


@pytest.mark.parametrize("ratio", [(), ("--max-ratio", "1.15")])
def test_ratio_limit_is_exact(
    harness: ModuleType, tmp_path: Path, capsys: pytest.CaptureFixture[str], ratio: tuple[str, ...]
) -> None:
    baseline = tmp_path / "baseline.json"
    assert harness.run([*WORKLOAD]) == 0
    result = json.loads(capsys.readouterr().out)
    baseline.write_text(json.dumps({**result, "peak_rss_bytes": 400 * 1024 * 1024}), encoding="utf-8")
    limit = 482_344_960  # 400 MiB times 1.15; as floats the product is slightly less
    for peak, code in ((limit - 4096, 0), (limit, 0), (limit + 1, 1), (limit + 4096, 1)):
        harness.peak = peak
        assert harness.run([*WORKLOAD, "--baseline", str(baseline), *ratio]) == code, peak
        assert f"peak {peak} limit {limit} (ratio 1.15)" in capsys.readouterr().err


def test_require_masked_fails_on_local_report() -> None:
    done = _run("--records", "400", "--profile", "local", "--require-masked")
    assert done.returncode == 3
    assert json.loads(done.stdout)["person_names"] == 200
    assert json.loads(done.stdout)["unmasked_name_hits"] > 0


def test_require_masked_passes_on_shareable_report() -> None:
    done = _run("--records", "400", "--profile", "shareable", "--require-masked")
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout)["unmasked_name_hits"] == 0


def test_committed_baseline_matches_generated_workload(tmp_path: Path) -> None:
    baseline = json.loads((ROOT / "benchmarks" / "html-peak-baseline.json").read_text(encoding="utf-8"))
    assert baseline["records"] == 90000
    assert baseline["profile"] == "shareable"
    # Build the input only. The memory measurement runs separately in the benchmark.
    build_workload = runpy.run_path(str(HARNESS))["build_workload"]
    digest, people, _ = build_workload(tmp_path, baseline["records"])
    assert baseline["person_names"] == people > 0
    assert baseline["workload_sha256"] == digest
