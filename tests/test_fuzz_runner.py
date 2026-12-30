"""The fuzz runner and harnesses (fuzz/): what a worker leaves behind, how it ends, and that targets reach their paths.

Inputs are synthetic: constructed here, or the samples under examples/ and tests/fixtures/ that fuzz/seeds.py names.
"""
from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
import types
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

pytestmark = pytest.mark.skipif(not (ROOT / "fuzz" / "run.py").is_file(), reason="the fuzz/ tree is not in this checkout")
needs_alarm = pytest.mark.skipif(not hasattr(signal, "setitimer"), reason="needs POSIX interval timers")


@pytest.fixture(autouse=True)
def _restore_environment():
    """As in test_fuzz_smoke.py: bootstrap() must not leave the harness's paths in the environment of later tests."""
    saved = dict(os.environ)
    yield
    os.environ.clear()
    os.environ.update(saved)


def _runner(tmp_path: Path, test_one_input: Any, stop_on_crash: bool = False) -> Any:
    from fuzz import run

    module = types.SimpleNamespace(NAME="constructed", TestOneInput=test_one_input)
    return run.Runner(module, tmp_path / "crashes", stop_on_crash, tmp_path / "stats.json", "fallback", set())


# ------------------------------------------------------------------------------------------------------------ mcp_inputs


@pytest.mark.parametrize("fails", [False, True])
def test_mcp_harness_watches_os_open_only_while_an_input_runs(monkeypatch: pytest.MonkeyPatch, fails: bool) -> None:
    """The watcher stayed in place of os.open for the rest of the process, and it is not in os.supports_dir_fd: tests
    that ask for directory-relative opens were then skipped."""
    pytest.importorskip("mcp")
    from fuzz.targets import mcp_inputs

    real, supported = os.open, os.open in os.supports_dir_fd
    mcp_inputs.setup()
    assert os.open is real
    seen: list[bool] = []

    def tool() -> dict[str, str]:
        seen.append(os.open is mcp_inputs._watching_open)
        if fails:
            raise RuntimeError("constructed")
        return {}

    monkeypatch.setitem(mcp_inputs._ctx, "handlers", {"tool": tool})
    monkeypatch.setitem(mcp_inputs._ctx, "signatures", {"tool": mcp_inputs.inspect.signature(tool)})
    monkeypatch.setitem(mcp_inputs._ctx, "names", ["tool"])
    if fails:
        with pytest.raises(RuntimeError, match="constructed"):
            mcp_inputs.TestOneInput(b"\x00")
    else:
        mcp_inputs.TestOneInput(b"\x00")
    assert seen == [True]
    assert os.open is real
    assert (os.open in os.supports_dir_fd) is supported


# ----------------------------------------------------------------------------------------------------- assessment_import


def _scuba_file(tmp_path: Path, raw_section: str) -> tuple[Path, bytes]:
    from fuzz import seeds

    document = {**seeds.assessment_documents()[1], "Raw": "RAW"}
    raw = json.dumps(document).replace('"RAW"', raw_section).encode("utf-8")
    path = tmp_path / "ScubaResults_x.json"
    path.write_bytes(raw)
    path.chmod(0o600)
    return path, raw


# ---------------------------------------------------------------------------------------------------- statistics and log


def _worker(monkeypatch: pytest.MonkeyPatch, script: str) -> None:
    """Make run.main start `script` in place of a worker. The crash directory is its first argument."""
    from fuzz import run

    real = subprocess.Popen

    def start(command: list[str], **kwargs: Any) -> Any:
        return real([sys.executable, "-c", script, command[command.index("--crashes") + 1]], **kwargs)

    monkeypatch.setattr(run.subprocess, "Popen", start)


def test_statistics_are_replaced_whole(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from fuzz import run

    runner = _runner(tmp_path, lambda _data: None)
    runner.flush(force=True)
    before = runner.stats_path.read_bytes()

    def killed(_source: Any, _target: Any) -> None:
        raise KeyboardInterrupt

    runner.execs = 9
    with monkeypatch.context() as patch:
        patch.setattr(run.os, "replace", killed)
        with pytest.raises(KeyboardInterrupt):
            runner.flush(force=True)
    assert runner.stats_path.read_bytes() == before
    runner.flush(force=True)
    assert json.loads(runner.stats_path.read_text(encoding="utf-8"))["execs"] == 9


@pytest.mark.parametrize("content", [None, "", '{"target": "cli_reda', "[]"])
@pytest.mark.parametrize(("child", "expected"), [(3, 3), (77, 77), (0, 2)])
def test_missing_or_cut_statistics_still_give_a_current_summary(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                                content: str | None, child: int, expected: int) -> None:
    from fuzz import run

    crashes = tmp_path / "crashes"
    crashes.mkdir()
    (crashes / "summary.json").write_text('{"exit_code": 0, "execs": 12345}', encoding="utf-8")   # of an earlier run
    write = "" if content is None else f"(pathlib.Path(sys.argv[1]) / 'stats.json').write_text({content!r})"
    _worker(monkeypatch, f"import pathlib, sys\n{write}\nprint('#5 cov: 7 ft: 8')\nsys.exit({child})")
    assert run.main(["cli_redaction", "--crashes", str(crashes)]) == expected
    summary = json.loads((crashes / "summary.json").read_text(encoding="utf-8"))
    assert summary == {"target": "cli_redaction", "exit_code": child, "edge_coverage": 7, "features": 8}


# ---------------------------------------------------------------------------------------------------------------- alarms


@needs_alarm
@pytest.mark.parametrize("fails", [False, True])
def test_the_alarm_is_cancelled_before_crash_and_corpus_writes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                               fails: bool) -> None:
    from fuzz import run

    events: list[str] = []
    runner = _runner(tmp_path, lambda _data: None)

    def one_input(_data: bytes) -> None:
        events.append("input")
        runner.coverage.lines.add(("constructed", len(events)))
        if fails:
            raise ValueError("constructed")

    runner.module.TestOneInput = one_input
    runner.coverage = types.SimpleNamespace(lines=set())
    monkeypatch.setattr(run.signal, "setitimer", lambda _which, seconds: events.append("arm" if seconds else "cancel"))
    for name in ("record", "flush"):
        real = getattr(runner, name)
        monkeypatch.setattr(runner, name, lambda *args, _name=name, _real=real, **kwargs: (events.append(_name), _real(*args, **kwargs)))
    real_write = Path.write_bytes
    monkeypatch.setattr(Path, "write_bytes", lambda path, data: (events.append(f"write {path.parent.name}"), real_write(path, data))[1])
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    real_write(corpus / "seed", b"seed")
    before = signal.getsignal(signal.SIGALRM)
    run.run_fallback(runner, corpus, 1, 5, 1)

    assert "write corpus" in events and ("record" in events) is fails
    armed = False
    for event in events:
        if event in ("arm", "cancel"):
            assert armed is (event == "cancel")
            armed = event == "arm"
        else:
            assert armed is (event == "input"), event
    assert not armed
    assert signal.getsignal(signal.SIGALRM) is before


@needs_alarm
def test_a_hang_is_recorded_and_the_handler_restored_when_the_run_stops(tmp_path: Path) -> None:
    from fuzz import run
    from fuzz.common import FuzzTimeout

    def hang(_data: bytes) -> None:
        time.sleep(30)

    corpus = tmp_path / "corpus"
    corpus.mkdir()
    before = signal.getsignal(signal.SIGALRM)
    runner = _runner(tmp_path, hang, stop_on_crash=True)
    with pytest.raises(FuzzTimeout):
        run.run_fallback(runner, corpus, 10, 1, 1)
    assert runner.crash_total == 1
    assert signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0)
    assert signal.getsignal(signal.SIGALRM) is before


# ----------------------------------------------------------------------------------------------------------- directories


def _run_target(tmp_path: Path, target: str, seconds: int, **environment: str) -> tuple[subprocess.Popen[bytes], Path]:
    temporary = tmp_path / "tmp"
    temporary.mkdir()
    env = {**os.environ, "TMPDIR": str(temporary), **environment}
    env.pop("AUDITEX_FUZZ_TMP", None)
    process = subprocess.Popen([sys.executable, str(ROOT / "fuzz" / "run.py"), target, "--engine", "fallback", "--seconds", str(seconds),
                                "--corpus", str(tmp_path / "corpus"), "--crashes", str(tmp_path / "crashes")],
                               env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return process, temporary


@pytest.mark.parametrize("target", ["bundle_verify", "report_render", "mcp_inputs"])
def test_a_finished_run_leaves_no_temporary_directory(tmp_path: Path, target: str) -> None:
    if target == "mcp_inputs":
        pytest.importorskip("mcp")
    process, temporary = _run_target(tmp_path, target, 1)
    assert process.wait(timeout=120) == 0
    assert json.loads((tmp_path / "crashes" / "summary.json").read_text(encoding="utf-8"))["execs"] > 0
    assert list(temporary.iterdir()) == []
    assert any((tmp_path / "corpus").iterdir())


@pytest.mark.skipif(os.name != "posix", reason="needs POSIX signals")
def test_an_interrupted_run_removes_its_directories_and_keeps_corpus_crashes_and_log(tmp_path: Path) -> None:
    (tmp_path / "crashes").mkdir()
    (tmp_path / "crashes" / "crash-constructed").write_bytes(b"x")
    process, temporary = _run_target(tmp_path, "bundle_verify", 600)
    log = tmp_path / "crashes" / "run.log"
    try:
        deadline = time.monotonic() + 90
        while not (log.is_file() and "engine: fallback" in log.read_text(encoding="utf-8")):   # setup() is over
            assert process.poll() is None and time.monotonic() < deadline
            time.sleep(0.05)
        assert list(temporary.iterdir())
        process.send_signal(signal.SIGTERM)
        assert process.wait(timeout=60) == 128 + signal.SIGTERM
    finally:
        if process.poll() is None:
            process.kill()
    assert list(temporary.iterdir()) == []
    assert "engine: fallback" in log.read_text(encoding="utf-8")
    assert any((tmp_path / "corpus").iterdir())
    assert (tmp_path / "crashes" / "crash-constructed").read_bytes() == b"x"


@pytest.mark.parametrize("script", ["raise RuntimeError('setup failed')", "import os; os._exit(1)", "import os; os.abort()"])
def test_a_failed_worker_leaves_no_template(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, script: str) -> None:
    from fuzz import run

    temporary = tmp_path / "tmp"
    temporary.mkdir()
    monkeypatch.setenv("AUDITEX_FUZZ_TMP", str(temporary))
    marker = tmp_path / "made"
    _worker(monkeypatch, f"import pathlib, sys\nsys.path.insert(0, {str(ROOT)!r})\nfrom fuzz import common\n"
                         f"made = common.template_dir('constructed')\nassert made.is_dir()\n"
                         f"pathlib.Path({str(marker)!r}).write_text(str(made))\n{script}")
    before = signal.getsignal(signal.SIGTERM)
    assert run.main(["cli_redaction", "--crashes", str(tmp_path / "crashes")]) not in (0, 77)
    assert Path(marker.read_text(encoding="utf-8")).is_relative_to(temporary)
    assert list(temporary.iterdir()) == []
    assert signal.getsignal(signal.SIGTERM) is before


# ----------------------------------------------------------------------------------------------------- evaluation instant
