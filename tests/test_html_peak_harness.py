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
FIELD_TYPES = {
    "records": int,
    "profile": str,
    "workload_sha256": str,
    "peak_rss_bytes": int,
    "person_names": int,
    "unmasked_name_hits": int,
    "commit": str,
    "python": str,
}


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(HARNESS), *args], capture_output=True, text=True, timeout=300, check=False
    )


@pytest.fixture(scope="module")
def shareable_result() -> dict:
    done = _run("--records", "400", "--profile", "shareable")
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def test_json_fields_and_types(shareable_result: dict) -> None:
    assert set(shareable_result) == set(FIELD_TYPES)
    for key, kind in FIELD_TYPES.items():
        assert isinstance(shareable_result[key], kind), key
    assert shareable_result["records"] == 400
    assert shareable_result["profile"] == "shareable"
    assert shareable_result["person_names"] == 200
    assert shareable_result["peak_rss_bytes"] > 0
    assert len(shareable_result["workload_sha256"]) == 64


def test_workload_sha256_is_stable_per_count(shareable_result: dict, tmp_path: Path) -> None:
    again = _run("--records", "400", "--profile", "local")
    assert json.loads(again.stdout)["workload_sha256"] == shareable_result["workload_sha256"]
    other = _run("--records", "404", "--profile", "local")
    assert json.loads(other.stdout)["workload_sha256"] != shareable_result["workload_sha256"]


def test_ratio_exit_codes(shareable_result: dict, tmp_path: Path) -> None:
    tiny = tmp_path / "tiny.json"
    tiny.write_text(json.dumps({**shareable_result, "peak_rss_bytes": 1}), encoding="utf-8")
    assert _run("--records", "400", "--profile", "shareable", "--baseline", str(tiny)).returncode == 1
    huge = tmp_path / "huge.json"
    huge.write_text(json.dumps({**shareable_result, "peak_rss_bytes": 10**12}), encoding="utf-8")
    assert _run("--records", "400", "--profile", "shareable", "--baseline", str(huge)).returncode == 0


def test_usage_errors(shareable_result: dict, tmp_path: Path) -> None:
    assert _run("--records", "400", "--profile", "shareable", "--max-ratio", "1.1").returncode == 2
    assert _run("--records", "401", "--profile", "shareable").returncode == 2
    assert _run("--records", "400", "--profile", "shareable", "--baseline", str(tmp_path / "no.json")).returncode == 2
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({**shareable_result, "workload_sha256": "0" * 64}), encoding="utf-8")
    done = _run("--records", "400", "--profile", "shareable", "--baseline", str(bad))
    assert done.returncode == 2
    assert "baseline workload differs" in done.stderr
    assert done.stdout == ""
    assert _run("--records", "400", "--profile", "shareable", "--max-ratio", "0", "--baseline", str(bad)).returncode == 2


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("python", 3),
        ("peak_rss_bytes", -5),
        ("peak_rss_bytes", 0),
        ("peak_rss_bytes", True),
        ("records", "400"),
        ("profile", "other"),
        ("workload_sha256", "xyz"),
        ("person_names", -1),
        ("unmasked_name_hits", 1.5),
        ("commit", ""),
    ],
)
def test_malformed_baseline_exits_2_without_json(shareable_result: dict, tmp_path: Path, key: str, value: object) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({**shareable_result, key: value}), encoding="utf-8")
    done = _run("--records", "400", "--profile", "shareable", "--baseline", str(bad))
    assert done.returncode == 2
    assert done.stdout == ""
    assert "malformed baseline" in done.stderr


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


@pytest.mark.parametrize(
    "extra",
    [("--baseline", ""), ("--baseline=",), ("--baseline", "missing.json", "--baseline", ""),
     ("--baseline", "", "--max-ratio", "1.1")],
)
def test_empty_baseline_is_refused_before_the_workload_is_built(
    harness: ModuleType, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], extra: tuple[str, ...]
) -> None:
    monkeypatch.setattr(harness, "build_workload", lambda *_: pytest.fail("the workload was built"))
    assert harness.run([*WORKLOAD, *extra]) == 2
    out, err = capsys.readouterr()
    assert out == ""
    assert "--baseline needs a file name" in err


def test_omitted_baseline_makes_no_comparison(harness: ModuleType, capsys: pytest.CaptureFixture[str]) -> None:
    assert harness.run([*WORKLOAD]) == 0
    out, err = capsys.readouterr()
    assert json.loads(out)["peak_rss_bytes"] == 1
    assert "limit" not in err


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


@pytest.mark.parametrize("ratio", ["0", "-1.15", "nan", "inf", "-inf", "1e999", "1e-999", "23/20", "", "ratio"])
def test_invalid_ratio_is_refused(harness: ModuleType, capsys: pytest.CaptureFixture[str], ratio: str) -> None:
    with pytest.raises(SystemExit) as stop:
        harness.run([*WORKLOAD, "--baseline", "baseline.json", f"--max-ratio={ratio}"])
    assert stop.value.code == 2
    out, err = capsys.readouterr()
    assert out == ""
    assert "--max-ratio" in err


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
