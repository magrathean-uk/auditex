#!/usr/bin/env python3
"""Run one fuzz target.

    python fuzz/run.py <target> [--seconds N] [--corpus DIR] [--crashes DIR] [-- atheris args]

Engine: Atheris (libFuzzer with Python coverage) when it imports; otherwise a plain random-mutation loop with the same
harnesses, same crash recording and, on Python 3.12+, line coverage from sys.monitoring. Crashes are recorded and the
run continues (a unique traceback site is written once); `--stop-on-crash` restores libFuzzer's stop-at-first-crash.
Exit code: 0 clean, 77 for a new crash (also known crashes with `--strict`) or worker exit codes 66, 70, 71 and 77,
and 2 for bad usage, setup failure or a worker that exited 0 without readable statistics. Other worker exit codes pass
through. A one-line JSON summary (`FUZZ-SUMMARY`) ends the output and is also written to `<crashes>/summary.json`.
"""
from __future__ import annotations

import argparse
import ast
import contextlib
import hashlib
import importlib
import json
import os
import random
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

ATHERIS_SPEC = "atheris==3.0.0"
CRASH_CAP = 50
KNOWN_CRASHES = HERE / "known-crashes.txt"
INTERESTING = (b"\x00", b"\xff", b"\x7f", b"\x80", b"{", b"}", b"[", b"]", b'"', b"null", b"-1")


def build_parser() -> argparse.ArgumentParser:
    from fuzz.targets import TARGETS

    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("target", choices=TARGETS)
    parser.add_argument("--seconds", type=int, default=30, help="Wall-clock budget (default 30).")
    parser.add_argument("--corpus", type=Path, default=None, help="Corpus directory (default fuzz/out/corpus/<target>).")
    parser.add_argument("--crashes", type=Path, default=None, help="Crash directory (default fuzz/out/crashes/<target>).")
    parser.add_argument("--engine", choices=("auto", "atheris", "fallback"), default="auto")
    parser.add_argument("--timeout", type=int, default=None, help="Per-input limit in seconds (a hang is a crash).")
    parser.add_argument("--seed", type=int, default=1, help="Random seed for the fallback engine and libFuzzer.")
    parser.add_argument("--stop-on-crash", action="store_true", help="Stop at the first crash (libFuzzer behaviour).")
    parser.add_argument("--strict", action="store_true", help="Exit 77 for crashes listed in fuzz/known-crashes.txt too.")
    parser.add_argument("--_child", action="store_true", help=argparse.SUPPRESS)
    return parser


def load_known() -> set[str]:
    """Signatures already triaged (fuzz/known-crashes.txt): still recorded, but they do not fail the run."""
    if not KNOWN_CRASHES.is_file():
        return set()
    lines = (line.split("#", 1)[0].strip() for line in KNOWN_CRASHES.read_text(encoding="utf-8").splitlines())
    return {line for line in lines if line}


def split_args(argv: list[str]) -> tuple[list[str], list[str]]:
    if "--" in argv:
        index = argv.index("--")
        return argv[:index], argv[index + 1:]
    return argv, []


def atheris_available() -> bool:
    try:
        import atheris  # noqa: F401
    except ImportError:
        return False
    return True


# ----------------------------------------------------------------------------------------------------------- runner


class Runner:
    """Wraps TestOneInput: counts, records crashes (deduplicated by exception type and source line), flushes stats."""

    def __init__(self, module: Any, crashes: Path, stop_on_crash: bool, stats_path: Path, engine: str,
                 known: set[str]) -> None:
        self.module = module
        self.known = known
        self.crashes = crashes
        self.stop_on_crash = stop_on_crash
        self.stats_path = stats_path
        self.engine = engine
        self.execs = 0
        self.crash_total = 0
        self.signatures: dict[str, str] = {}
        self.started = time.monotonic()
        self._flushed = 0.0
        self.coverage: Any = None
        self.phase = "starting"
        self.startup_seconds: float | None = None
        self.limit: Callable[[], AbstractContextManager[None]] = contextlib.nullcontext  # around the input alone

    def _signature(self, exc: BaseException) -> str:
        """`ExceptionType|path-under-src:line` of the last product frame (an oracle failure names its own signature)."""
        named = getattr(exc, "signature", None)
        if isinstance(named, str):
            return f"{type(exc).__name__}|{named}"
        frames = traceback.extract_tb(exc.__traceback__)
        product = [f for f in frames if str(ROOT / "src") in f.filename]
        site = (product or frames or [None])[-1]
        if site is None:
            return f"{type(exc).__name__}|unknown"
        path = Path(site.filename)
        shown = path.relative_to(ROOT / "src") if product else path.name
        return f"{type(exc).__name__}|{shown}:{site.lineno}"

    def record(self, data: bytes, exc: BaseException) -> None:
        self.crash_total += 1
        signature = self._signature(exc)
        if signature in self.signatures or len(self.signatures) >= CRASH_CAP:
            return
        stem = f"crash-{hashlib.sha1(signature.encode()).hexdigest()[:8]}-{hashlib.sha1(data).hexdigest()[:8]}"
        self.crashes.mkdir(parents=True, exist_ok=True)
        (self.crashes / stem).write_bytes(data)
        text = "".join(traceback.format_exception(exc))
        (self.crashes / f"{stem}.txt").write_text(f"{signature}\n{text}", encoding="utf-8")
        self.signatures[signature] = stem
        label = "CRASH (known)" if signature in self.known else "CRASH"
        print(f"{label} {signature} -> {stem}", file=sys.stderr, flush=True)
        self.flush(force=True)   # the parent reads the exit code from stats.json, and atheris.Fuzz() does not return

    def call(self, data: bytes) -> None:
        self.execs += 1
        try:
            with self.limit():
                self.module.TestOneInput(data)
        except (KeyboardInterrupt, SystemExit):
            raise
        except BaseException as exc:  # noqa: BLE001 - every failure, including sandbox violations and hangs, is a finding
            self.record(data, exc)
            if self.stop_on_crash:
                raise
        self.flush()

    def summary(self) -> dict[str, Any]:
        seconds = max(time.monotonic() - self.started, 1e-9)
        return {
            "target": self.module.NAME, "engine": self.engine, "execs": self.execs, "seconds": round(seconds, 1),
            "execs_per_sec": round(self.execs / seconds, 2), "crash_events": self.crash_total,
            "unique_crashes": len(self.signatures),
            "known_crashes": len([s for s in self.signatures if s in self.known]),
            "new_crashes": len([s for s in self.signatures if s not in self.known]),
            "signatures": sorted(self.signatures), "crash_files": sorted(self.signatures.values()),
            "line_coverage": len(self.coverage.lines) if self.coverage else None,
            "phase": self.phase, "startup_seconds": self.startup_seconds,
        }

    def started_fuzzing(self, startup_seconds: float) -> None:
        """Import, instrumentation and setup are over: write stats now (execs 0), before the engine's first input."""
        self.phase, self.startup_seconds = "fuzzing", round(startup_seconds, 1)
        self.started = time.monotonic()
        self.flush(force=True)

    def flush(self, force: bool = False) -> None:
        now = time.monotonic()
        if force or now - self._flushed >= 1.0:
            self._flushed = now
            self.stats_path.parent.mkdir(parents=True, exist_ok=True)
            partial = self.stats_path.with_name(f"{self.stats_path.name}.tmp")  # a killed worker leaves the last whole file
            partial.write_text(json.dumps(self.summary()), encoding="utf-8")
            os.replace(partial, self.stats_path)


class LineCoverage:
    """First-hit line coverage of src/ through sys.monitoring (Python 3.12+); the event disables itself per line."""

    def __init__(self, prefix: str) -> None:
        self.lines: set[tuple[str, int]] = set()
        self.prefix = prefix
        monitoring = sys.monitoring
        self.tool = monitoring.COVERAGE_ID
        monitoring.use_tool_id(self.tool, "auditex-fuzz")
        monitoring.register_callback(self.tool, monitoring.events.LINE, self._line)
        monitoring.set_events(self.tool, monitoring.events.LINE)

    def _line(self, code: Any, line: int) -> Any:
        if code.co_filename.startswith(self.prefix):
            self.lines.add((code.co_filename, line))
        return sys.monitoring.DISABLE


# ------------------------------------------------------------------------------------------------------ fallback engine


def mutate(data: bytes, rng: random.Random, pool: list[bytes]) -> bytes:
    if rng.random() < 0.3:
        return rng.randbytes(rng.randint(4, 96))
    out = bytearray(data or b"{")
    for _ in range(rng.randint(1, 4)):
        choice = rng.randrange(7)
        position = rng.randrange(len(out) + 1)
        if choice == 0 and out:
            out[min(position, len(out) - 1)] ^= 1 << rng.randrange(8)
        elif choice == 1 and out:
            out[min(position, len(out) - 1)] = rng.randrange(256)
        elif choice == 2:
            out[position:position] = rng.randbytes(rng.randint(1, 8))
        elif choice == 3 and len(out) > 1:
            end = min(len(out), position + rng.randint(1, 16))
            del out[position:end]
        elif choice == 4 and out:
            start = min(position, len(out) - 1)
            chunk = out[start:start + rng.randint(1, 32)]
            out[position:position] = chunk
        elif choice == 5:
            out[position:position] = rng.choice(INTERESTING)
        elif choice == 6 and pool:
            other = rng.choice(pool)
            out[position:] = other[rng.randrange(len(other) + 1):]
    return bytes(out)


@contextlib.contextmanager
def input_alarms(runner: Runner, timeout: int) -> Iterator[None]:
    """Give each input of `runner` a SIGALRM limit, cancelled before a crash, the statistics or the corpus is written."""
    if not hasattr(signal, "setitimer"):
        yield
        return

    def on_alarm(_signum: int, _frame: Any) -> None:
        from fuzz.common import FuzzTimeout

        raise FuzzTimeout(f"input ran longer than {timeout}s")

    @contextlib.contextmanager
    def limit() -> Iterator[None]:
        signal.setitimer(signal.ITIMER_REAL, timeout)
        try:
            yield
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)

    previous_handler, previous_limit = signal.signal(signal.SIGALRM, on_alarm), runner.limit
    runner.limit = limit
    try:
        yield
    finally:
        runner.limit = previous_limit
        signal.signal(signal.SIGALRM, signal.SIG_DFL if previous_handler is None else previous_handler)


def run_fallback(runner: Runner, corpus: Path, seconds: int, timeout: int, seed: int) -> None:
    with input_alarms(runner, timeout):
        _fallback_loop(runner, corpus, seconds, seed)


def _fallback_loop(runner: Runner, corpus: Path, seconds: int, seed: int) -> None:
    rng = random.Random(seed)
    pool = [path.read_bytes() for path in sorted(corpus.iterdir()) if path.is_file()] or [b"\x00"]
    deadline = time.monotonic() + seconds
    last_report = time.monotonic()
    for data in pool:  # seeds first
        if time.monotonic() >= deadline:
            break
        runner.call(data)
    while time.monotonic() < deadline:
        data = mutate(rng.choice(pool), rng, pool)
        before = len(runner.coverage.lines) if runner.coverage else 0
        runner.call(data)
        if runner.coverage and len(runner.coverage.lines) > before and len(pool) < 2000:
            pool.append(data)
            (corpus / f"id-{hashlib.sha1(data).hexdigest()[:12]}").write_bytes(data)
        if time.monotonic() - last_report >= 5:
            last_report = time.monotonic()
            cov = len(runner.coverage.lines) if runner.coverage else "n/a"
            rate = runner.execs / max(time.monotonic() - runner.started, 1e-9)
            print(f"#{runner.execs} cov: {cov} exec/s: {rate:.1f} corp: {len(pool)} crashes: {len(runner.signatures)}",
                  file=sys.stderr, flush=True)


# ------------------------------------------------------------------------------------------------------------ child


def preload_modules(target: str) -> tuple[str, ...]:
    """The harness's PRELOAD names (a literal tuple, read without importing the harness): modules imported plainly before
    Atheris instruments the rest, so a heavy import the target only passes through costs no instrumentation."""
    tree = ast.parse((HERE / "targets" / f"{target}.py").read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "PRELOAD" for t in node.targets):
            return tuple(ast.literal_eval(node.value))
    return ()


def run_child(args: argparse.Namespace, extra: list[str]) -> int:
    began = time.monotonic()
    from fuzz import common

    common.bootstrap()
    corpus = args.corpus or HERE / "out" / "corpus" / args.target
    crashes = args.crashes or HERE / "out" / "crashes" / args.target
    use_atheris = args.engine == "atheris" or (args.engine == "auto" and atheris_available())
    if use_atheris:
        import atheris

        for name in preload_modules(args.target):
            importlib.import_module(name)
        with atheris.instrument_imports(include=["azure_tenant_audit", "auditex"]):
            module = importlib.import_module(f"fuzz.targets.{args.target}")
    else:
        module = importlib.import_module(f"fuzz.targets.{args.target}")
    engine = "atheris" if use_atheris else "fallback"
    timeout = args.timeout or getattr(module, "TIMEOUT", 20)

    corpus.mkdir(parents=True, exist_ok=True)
    crashes.mkdir(parents=True, exist_ok=True)
    if not any(corpus.iterdir()):
        from fuzz import seeds

        for name, data in seeds.seeds_for(args.target):
            (corpus / name).write_bytes(data)
    module.setup()
    runner = Runner(module, crashes, args.stop_on_crash, crashes / "stats.json", engine, load_known())
    runner.started_fuzzing(time.monotonic() - began)   # Atheris instrumentation alone is seconds of CPU per process
    print(f"engine: {engine}; target: {args.target}; seconds: {args.seconds}; corpus: {corpus.name}", file=sys.stderr, flush=True)
    if use_atheris:
        import atheris

        libfuzzer = [sys.argv[0], str(corpus), f"-max_total_time={args.seconds}", f"-artifact_prefix={crashes}/",
                     f"-timeout={timeout}", f"-seed={args.seed}", "-rss_limit_mb=0", "-print_final_stats=1", *extra]
        atheris.Setup(libfuzzer, runner.call)
        atheris.Fuzz()
        runner.phase = "done"
        runner.flush(force=True)
    else:
        if sys.version_info >= (3, 12):
            runner.coverage = LineCoverage(str(ROOT / "src"))
        if extra:
            print("note: arguments after -- are for Atheris and are ignored by the fallback engine", file=sys.stderr)
        run_fallback(runner, corpus, args.seconds, timeout, args.seed)
        runner.phase = "done"
        runner.flush(force=True)
    return 0


# ----------------------------------------------------------------------------------------------------------- parent


_LIBFUZZER_STATS = {"number_of_executed_units": "libfuzzer_execs", "average_exec_per_sec": "libfuzzer_execs_per_sec"}


def read_libfuzzer_line(line: str, found: dict[str, Any]) -> None:
    """Keep the latest libFuzzer counters of a log in `found`, one line at a time."""
    for edges, features in re.findall(r"cov: (\d+) ft: (\d+)", line):
        found["edge_coverage"], found["features"] = int(edges), int(features)
    for name, value in re.findall(r"stat::(\w+):\s+(\d+)", line):
        if name in _LIBFUZZER_STATS:
            found[_LIBFUZZER_STATS[name]] = int(value)


def read_stats(path: Path) -> dict[str, Any] | None:
    """The worker's statistics, or None when it left no whole file (killed during start-up, say)."""
    try:
        stats = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return stats if isinstance(stats, dict) and stats else None


@contextlib.contextmanager
def worker_root() -> Iterator[Path]:
    """The temporary directory a worker keeps everything in. The parent removes it, however the worker or the run ends:
    SIGTERM (a job scheduler, `timeout`) unwinds the parent as Ctrl-C does."""
    def on_terminate(signum: int, _frame: Any) -> None:
        signal.signal(signum, signal.SIG_IGN)  # a second one must not cut the clean-up short
        raise SystemExit(128 + signum)

    owns_signals = threading.current_thread() is threading.main_thread()
    previous = signal.signal(signal.SIGTERM, on_terminate) if owns_signals else None
    try:
        with tempfile.TemporaryDirectory(prefix="auditex-fuzz-run-", dir=os.environ.get("AUDITEX_FUZZ_TMP") or None,
                                         ignore_cleanup_errors=True) as root:
            yield Path(root)
    finally:
        if owns_signals:
            signal.signal(signal.SIGTERM, signal.SIG_DFL if previous is None else previous)


def run_worker(command: list[str], environment: dict[str, str], log_path: Path) -> tuple[int, dict[str, Any]]:
    """Run the worker, copying its output to stderr and `log_path` as it comes; its exit code and libFuzzer counters."""
    counters: dict[str, Any] = {}
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace",
                               env=environment)
    try:
        assert process.stdout is not None
        with process.stdout, log_path.open("w", encoding="utf-8", buffering=1) as log:
            for line in process.stdout:
                log.write(line)
                sys.stderr.write(line)
                read_libfuzzer_line(line, counters)
        return process.wait(), counters
    finally:
        if process.poll() is None:  # the parent was interrupted: the worker must be gone before its directory is
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def main(argv: list[str] | None = None) -> int:
    own, extra = split_args(list(sys.argv[1:] if argv is None else argv))
    parser = build_parser()
    args = parser.parse_args(own)
    if args.engine == "atheris" and not atheris_available():
        print(f"atheris is not installed (pip install -r fuzz/requirements.txt, pinned {ATHERIS_SPEC})", file=sys.stderr)
        return 2
    if args._child:
        return run_child(args, extra)

    crashes = args.crashes or HERE / "out" / "crashes" / args.target
    crashes.mkdir(parents=True, exist_ok=True)
    stats = crashes / "stats.json"
    for stale in (stats, crashes / "summary.json"):
        stale.unlink(missing_ok=True)
    command = [sys.executable, str(HERE / "run.py"), args.target, "--_child", "--seconds", str(args.seconds),
               "--engine", args.engine, "--seed", str(args.seed), "--crashes", str(crashes)]
    if args.corpus:
        command += ["--corpus", str(args.corpus)]
    if args.timeout:
        command += ["--timeout", str(args.timeout)]
    if args.stop_on_crash:
        command.append("--stop-on-crash")
    if args.strict:
        command.append("--strict")
    if extra:
        command += ["--", *extra]
    with worker_root() as root:
        environment = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONUNBUFFERED="1", AUDITEX_FUZZ_TMP=str(root))
        code, counters = run_worker(command, environment, crashes / "run.log")
    recorded = read_stats(stats)
    if recorded is None:
        print(f"the worker left no readable {stats.name}: its executions and crashes are not known", file=sys.stderr)
    summary: dict[str, Any] = {"target": args.target, "exit_code": code, **(recorded or {}), **counters}
    summary["exit_code"] = code
    (crashes / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print("FUZZ-SUMMARY " + json.dumps(summary))
    failing = summary.get("unique_crashes", 0) if args.strict else summary.get("new_crashes", 0)
    if failing or code in (66, 70, 71, 77):
        return 77
    if code == 0 and recorded is None:
        return 2   # not a clean run: nothing says what it did
    return code


if __name__ == "__main__":
    raise SystemExit(main())
