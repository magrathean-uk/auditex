"""Release tooling: make dist, release smoke, release-check, audit-deps, audit-full and Dependabot (lane fixes)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tomllib
from collections import Counter
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PYPROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
VERSION = PYPROJECT["project"]["version"]


def _head_version() -> str:
    """The version make dist builds: pyproject.toml as committed in HEAD, not the working tree."""
    shown = subprocess.run(["git", "show", "HEAD:pyproject.toml"], cwd=ROOT, capture_output=True, text=True, check=True)
    return tomllib.loads(shown.stdout)["project"]["version"]

needs_git_checkout = pytest.mark.skipif(
    shutil.which("git") is None or shutil.which("make") is None or not (ROOT / ".git").exists(),
    reason="needs make and a git checkout",
)


def _env(**extra: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in {"SOURCE_DATE_EPOCH", "MAKEFLAGS", "MAKELEVEL", "MFLAGS"}}
    env.update(extra)
    return env


def _make(*args: str, umask: str = "022", cwd: Path = ROOT, env: dict[str, str] | None = None,
          timeout: int = 300) -> subprocess.CompletedProcess[str]:
    command = " ".join(["umask", umask, "&&", "exec", "make", "--no-print-directory", *[_quote(a) for a in args]])
    return subprocess.run(["sh", "-c", command], cwd=cwd, env=env or _env(), capture_output=True, text=True,
                          timeout=timeout)


def _quote(value: str) -> str:
    return shlex.quote(value)


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


# R070: make dist leaves only the artefacts of this build in the dist folder.
@needs_git_checkout
def test_dist_replaces_stale_artefacts(tmp_path: Path) -> None:
    dist = tmp_path / "dist"
    dist.mkdir()
    (dist / "auditex-0.0.1-py3-none-any.whl").write_bytes(b"stale")
    (dist / "auditex-0.0.1.tar.gz").write_bytes(b"stale")
    (dist / "auditex-0.0.1.tar.gz.cdx.json").write_bytes(b"stale")
    (dist / "SHA256SUMS").write_bytes(b"stale")

    run = _make("dist", f"DIST_DIR={dist}", f"PYTHON={sys.executable}")

    assert run.returncode == 0, run.stderr[-3000:]
    built = _head_version()
    wheel, sdist = f"auditex-{built}-py3-none-any.whl", f"auditex-{built}.tar.gz"
    assert sorted(p.name for p in dist.iterdir()) == ["SHA256SUMS", wheel, f"{wheel}.cdx.json", sdist,
                                                      f"{sdist}.cdx.json"]
    # M20: SHA256SUMS covers the wheel, the sdist and both SBOMs, and each SBOM names its artefact's digest.
    sums = dict(reversed(line.split("  ", 1)) for line in (dist / "SHA256SUMS").read_text(encoding="ascii").splitlines())
    assert sums == {p.name: _sha(p) for p in dist.iterdir() if p.name != "SHA256SUMS"}
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()
    for artefact in (wheel, sdist):
        doc = json.loads((dist / f"{artefact}.cdx.json").read_text(encoding="ascii"))
        component = doc["metadata"]["component"]
        assert component["hashes"] == [{"alg": "SHA-256", "content": sums[artefact]}]
        assert {"name": "auditex:git-commit", "value": head} in component["properties"]


# R070: release smoke refuses an ambiguous dist folder instead of testing whichever file sorts first.
def test_release_smoke_refuses_more_than_one_wheel(tmp_path: Path) -> None:
    dist = tmp_path / "dist"
    dist.mkdir()
    for name in ("auditex-1.7.0-py3-none-any.whl", f"auditex-{VERSION}-py3-none-any.whl",
                 "auditex-1.7.0.tar.gz", f"auditex-{VERSION}.tar.gz"):
        (dist / name).write_bytes(b"x")
    run = subprocess.run(["bash", str(ROOT / "scripts" / "release-smoke.sh"), str(dist), str(tmp_path / "smoke")],
                         env=_env(PYTHON="false"), capture_output=True, text=True, timeout=60)
    assert run.returncode == 2, (run.returncode, run.stderr)
    assert "exactly one wheel" in run.stderr


@pytest.mark.parametrize("logical", [True, False])
def test_release_smoke_uses_private_physical_scratch(tmp_path: Path, logical: bool) -> None:
    dist = tmp_path / "dist"
    dist.mkdir()
    (dist / f"auditex-{VERSION}-py3-none-any.whl").touch()
    (dist / f"auditex-{VERSION}.tar.gz").touch()
    physical = tmp_path / "physical parent with spaces"
    physical.mkdir()
    alias = tmp_path / "logical parent"
    alias.symlink_to(physical, target_is_directory=True)
    capture = tmp_path / "venv-path"
    interpreter = tmp_path / "fake-python"
    interpreter.write_text('#!/bin/bash\nprintf "%s" "$3" > "$CAPTURE"\nexit 42\n', encoding="utf-8")
    interpreter.chmod(0o755)
    parent = alias if logical else physical
    run = subprocess.run(
        ["bash", str(ROOT / "scripts" / "release-smoke.sh"), str(dist), str(parent)],
        env=_env(PYTHON=str(interpreter), CAPTURE=str(capture)), capture_output=True, text=True, timeout=60,
    )
    assert run.returncode == 42, run.stderr
    venv = Path(capture.read_text(encoding="utf-8"))
    scratch = venv.parent
    assert scratch.parent == physical.resolve()
    assert scratch.stat().st_mode & 0o777 == 0o700
    assert (scratch / "cwd").is_dir()


def test_release_smoke_refuses_a_wheel_of_another_version(tmp_path: Path) -> None:
    dist = tmp_path / "dist"
    dist.mkdir()
    (dist / "auditex-0.0.1-py3-none-any.whl").write_bytes(b"x")
    (dist / "auditex-0.0.1.tar.gz").write_bytes(b"x")
    run = subprocess.run(["bash", str(ROOT / "scripts" / "release-smoke.sh"), str(dist), str(tmp_path / "smoke")],
                         env=_env(PYTHON="false"), capture_output=True, text=True, timeout=60)
    assert run.returncode == 2, (run.returncode, run.stderr)
    assert f"auditex-{VERSION}" in run.stderr


# R136: the builder's umask must not change the wheel or sdist bytes.
@needs_git_checkout
def test_dist_bytes_do_not_depend_on_the_umask(tmp_path: Path) -> None:
    built = {}
    for umask in ("022", "077"):
        dist = tmp_path / f"dist-{umask}"
        run = _make("dist", f"DIST_DIR={dist}", f"PYTHON={sys.executable}", umask=umask)
        assert run.returncode == 0, run.stderr[-3000:]
        built[umask] = {p.name: _sha(p) for p in dist.iterdir()}
    assert built["022"] == built["077"]


# R137: the venv make install builds gets the setuptools that release-archive and dist need, at one pinned version.
def _setuptools_pin() -> str:
    pins = [dep for dep in PYPROJECT["project"]["optional-dependencies"]["test"] if dep.startswith("setuptools==")]
    assert len(pins) == 1, PYPROJECT["project"]["optional-dependencies"]["test"]
    return pins[0].split("==", 1)[1]


def test_test_extra_pins_setuptools_within_the_build_requirement() -> None:
    pin = _setuptools_pin()
    floor = next(req for req in PYPROJECT["build-system"]["requires"] if req.startswith("setuptools"))
    assert tuple(int(p) for p in pin.split(".")) >= tuple(int(p) for p in floor.split(">=", 1)[1].split("."))


@needs_git_checkout
@pytest.mark.parametrize("target", ["dist", "release-archive"])
def test_release_builds_stop_clearly_without_the_pinned_setuptools(tmp_path: Path, target: str) -> None:
    bare = tmp_path / "bare"
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(bare)], check=True, timeout=120)
    run = _make(target, f"PYTHON={bare / 'bin' / 'python'}", f"DIST_DIR={tmp_path / 'dist'}")
    assert run.returncode == 2, (run.returncode, run.stderr[-2000:])
    assert f"setuptools {_setuptools_pin()}" in run.stderr
    assert "Traceback" not in run.stderr


# R139: release-check tests the working tree but packages HEAD, so it must refuse uncommitted changes first.
def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-c", "commit.gpgsign=false", "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                    *args], cwd=repo, check=True, capture_output=True, timeout=60)


@needs_git_checkout
def test_release_check_refuses_uncommitted_changes(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "scripts").mkdir(parents=True)
    for name in ("Makefile", "pyproject.toml", ".pre-commit-config.yaml", "scripts/select-python.sh"):
        shutil.copy2(ROOT / name, repo / name)
    _git(repo, "init", "-q")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "init")
    with (repo / "pyproject.toml").open("a", encoding="utf-8") as handle:
        handle.write("\n# local change\n")

    run = _make("release-check", f"PYTHON={sys.executable}", cwd=repo, timeout=60)

    assert run.returncode == 2, (run.returncode, run.stderr[-2000:])
    assert "uncommitted" in run.stderr


# The fake resolves empty lists and records the arguments as received, including paths with spaces.
@pytest.fixture(scope="module")
def audit_dependency_resolutions(tmp_path_factory: pytest.TempPathFactory) -> tuple[list[list[str]], Path]:
    tmp_path = tmp_path_factory.mktemp("dependency-audit")
    log = tmp_path / "uv arguments.log"
    out = tmp_path / "dependency audit output"
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    (fake_bin / "uv").write_text(
        "#!/usr/bin/env bash\n"
        f"{{ printf '%q ' \"$@\"; printf '\\n'; }} >> {_quote(str(log))}\n"
        "if [[ \"$1 $2\" == 'pip compile' ]]; then\n"
        "  while [[ $# -gt 0 ]]; do if [[ \"$1\" == -o ]]; then : > \"$2\"; fi; shift; done\n"
        "elif [[ \"$1\" == venv ]]; then\n"
        "  dir=\"${@: -1}\"; mkdir -p \"$dir/bin\"\n"
        "  printf '#!/bin/sh\\nexit 0\\n' > \"$dir/bin/python\"; printf '#!/bin/sh\\nexit 0\\n' > \"$dir/bin/pip-audit\"\n"
        "  chmod +x \"$dir/bin/python\" \"$dir/bin/pip-audit\"\n"
        "fi\n",
        encoding="utf-8",
    )
    (fake_bin / "uv").chmod(0o755)
    env = _env(PATH=f"{fake_bin}:{os.environ['PATH']}")
    run = _make("audit-deps", f"PYTHON={sys.executable}", f"AUDIT_DEPS_DIR={out}",
                f"AUDIT_DEPS_IGNORE={tmp_path / 'none.json'}", env=env, timeout=60)

    assert run.returncode == 0, run.stderr[-2000:]
    commands = [shlex.split(line) for line in log.read_text(encoding="utf-8").splitlines()]
    return [words for words in commands if words[:2] == ["pip", "compile"]], out


def _uv_option_values(words: list[str], option: str) -> list[str]:
    values = []
    for index, word in enumerate(words):
        key, equals, value = word.partition("=")
        if key == option:
            values.append(value if equals else words[index + 1])
    return values


# R073: audit-deps resolves the base install and every extra pyproject.toml declares.
def test_audit_deps_resolves_every_declared_extra(audit_dependency_resolutions) -> None:
    compiles, out = audit_dependency_resolutions
    resolved = []
    for words in compiles:
        extras = _uv_option_values(words, "--extra")
        assert len(extras) <= 1, words
        resolved.append(extras[0] if extras else None)
        name = extras[0] if extras else "base"
        assert _uv_option_values(words, "-o") == [str(out / f"{name}.txt")], words
        assert _uv_option_values(words, "--python") == [sys.executable], words
    assert Counter(resolved) == Counter([None, *PYPROJECT["project"]["optional-dependencies"]])


# Wave-2 bot review (PR #168): PyPI ships llama-cpp-python 0.3.38 (the local-answer pin) as a source archive only, so
# a blanket --no-build fails on a clean cache. Every resolution forbids source builds except for that one package,
# which only has its metadata prepared (no llama.cpp compile; pip-audit reads the pinned list, nothing is installed).
def test_audit_deps_admits_only_the_source_only_pin_to_a_metadata_build(audit_dependency_resolutions) -> None:
    compiles, _ = audit_dependency_resolutions
    assert compiles
    for words in compiles:
        assert all(word.partition("=")[0] != "--no-build" for word in words), words
        assert _uv_option_values(words, "--only-binary") == [":all:"], words
        assert _uv_option_values(words, "--no-binary") == ["llama-cpp-python"], words
    assert "llama-cpp-python==" in "".join(PYPROJECT["project"]["optional-dependencies"]["local-answer"])


# R138: make audit-full runs the engine with the selected interpreter, not whatever python3 is on PATH.
def test_audit_full_uses_the_selected_python(tmp_path: Path) -> None:
    log = tmp_path / "python.log"
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    for name in ("python3", "selected-python"):
        (fake_bin / name).write_text(f"#!/usr/bin/env bash\nprintf '%s\\n' \"{name} $*\" >> {_quote(str(log))}\n", encoding="utf-8")
        (fake_bin / name).chmod(0o755)
    env = _env(PATH=f"{fake_bin}:{os.environ['PATH']}")
    run = _make("audit-full", f"PYTHON={fake_bin / 'selected-python'}", "TENANT_ID=contoso.onmicrosoft.com",
                "TENANT_NAME=CONTOSO", "CLIENT_ID=app-id", "CERTIFICATE_PATH=reader.key.pem",
                "CERTIFICATE_THUMBPRINT=0123456789ABCDEF0123456789ABCDEF01234567", env=env, timeout=60)

    assert run.returncode == 0, run.stderr[-2000:]
    (line,) = log.read_text(encoding="utf-8").splitlines()
    assert line.startswith("selected-python -P -m azure_tenant_audit --auditor-profile global-reader --tenant-name CONTOSO"), line


# R141: Ruff is pinned twice (dev extra and pre-commit hook) and make lint needs both equal, so Dependabot must not
# bump the pip pin alone; the pre-commit Ruff PR carries the matching pyproject.toml edit.
def test_dependabot_leaves_the_ruff_pin_to_the_pre_commit_update() -> None:
    text = (ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8")
    blocks = {}
    for block in text.split("- package-ecosystem:")[1:]:
        blocks[block.split("\n", 1)[0].strip().strip('"')] = block
    assert 'dependency-name: "ruff"' in blocks["pip"]
    assert 'dependency-name: "ruff"' not in blocks["pre-commit"]


def test_dependabot_ignore_rules_name_versions_it_can_read() -> None:
    """Dependabot refuses "3.1.x" for Python, so the rule held nothing back and it proposed the version all the same."""
    text = (ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8")
    versions = [item.strip().strip('"') for line in re.findall(r"versions: \[(.*)\]", text) for item in line.split(",")]
    assert versions
    for version in versions:
        assert re.fullmatch(r"(>=|<=|<|>|~=|==)?\s*\d+(\.\d+)*(\.\*)?", version), version


@needs_git_checkout
def test_release_check_refuses_untracked_files(tmp_path: Path) -> None:
    # Review of R139: an untracked file can satisfy a working-tree check while git archive HEAD leaves it out.
    repo = tmp_path / "repo"
    (repo / "scripts").mkdir(parents=True)
    for name in ("Makefile", "pyproject.toml", ".pre-commit-config.yaml", "scripts/select-python.sh"):
        shutil.copy2(ROOT / name, repo / name)
    _git(repo, "init", "-q")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "init")
    (repo / "configs").mkdir()
    (repo / "configs" / "new.json").write_text("{}", encoding="utf-8")

    run = _make("release-check", f"PYTHON={sys.executable}", cwd=repo, timeout=60)

    assert run.returncode == 2, (run.returncode, run.stderr[-2000:])
    assert "uncommitted" in run.stderr


def _smoke_resource_check() -> str:
    script = (ROOT / "scripts" / "release-smoke.sh").read_text(encoding="utf-8")
    blocks = re.findall(r"<<'PY'\n(.*?)\nPY\n", script, flags=re.S)
    return next(block for block in blocks if "_resource_adapters" in block)


# PR #151 review (coderabbit): an older Auditex data tree under the base interpreter (sys.base_prefix/auditex) is also
# an "installed" adapter, so a wheel missing a shipped directory would pass on the base copy. The smoke check must
# accept only the tree of the environment under test.
def test_release_smoke_accepts_only_the_tested_environment_data_tree(monkeypatch) -> None:
    import sysconfig

    from auditex import bootstrap
    from azure_tenant_audit import resources

    own = Path(sysconfig.get_paths()["data"]) / "auditex"
    monkeypatch.setattr(bootstrap, "build_doctor_report", lambda: {"readiness": {"core_ready": True}})
    check = _smoke_resource_check()

    monkeypatch.setattr(resources, "_resource_adapters", lambda: [resources.ResourceAdapter("installed", own)])
    exec(compile(check, "release-smoke", "exec"), {})

    foreign = Path("/opt/base-python/auditex")
    monkeypatch.setattr(resources, "_resource_adapters", lambda: [
        resources.ResourceAdapter("installed", own), resources.ResourceAdapter("installed", foreign)])
    with pytest.raises(AssertionError):
        exec(compile(check, "release-smoke", "exec"), {})


@needs_git_checkout
def test_make_source_roots_resolve_to_this_checkout_not_the_editable_install():
    env = _env()
    env.pop("PYTHONPATH", None)
    done = _make("source-roots", f"PYTHON={sys.executable}", env=env, timeout=120)
    assert done.returncode == 0, done.stderr
    lines = done.stdout.splitlines()
    assert lines[-2:] == [
        f"azure_tenant_audit source root: {ROOT / 'src' / 'azure_tenant_audit'}",
        f"auditex source root: {ROOT / 'src' / 'auditex'}",
    ]


ENGINE_TARGETS = ["test", "acceptance", "release-check", "sample", "contract-smoke", "source-roots"]


@pytest.mark.skipif(shutil.which("make") is None, reason="needs make")
@pytest.mark.parametrize("target", ENGINE_TARGETS)
def test_make_engine_targets_set_pythonpath_to_this_checkouts_src(target):
    env = _env()
    env.pop("PYTHONPATH", None)
    done = _make("-pRrn", target, f"PYTHON={sys.executable}", env=env, timeout=120)
    # GNU make 4 prints "target: PYTHONPATH := value"; make 3.81 prints the value in the target's block.
    expected = str(ROOT / "src")
    # release-check runs sub-makes, which also print databases under -n, so check every block for the target.
    blocks = [b for b in done.stdout.split("\n\n") if f"\n{target}:" in f"\n{b}"]
    assert f"{target}: PYTHONPATH := {expected}\n" in done.stdout or any(
        f"# PYTHONPATH := {expected}\n" in b for b in blocks
    ), target


# M20 release trust: release-check ends with two clean builds that must match byte for byte (repro-check).
@needs_git_checkout
def test_release_check_runs_the_reproducible_build_check() -> None:
    listed = _make("-n", "release-archive", "repro-check", f"PYTHON={sys.executable}", timeout=60)
    assert listed.returncode == 0, listed.stderr[-2000:]
    assert f"{sys.executable} scripts/check-reproducible-build.py" in listed.stdout
    recipe = (ROOT / "Makefile").read_text(encoding="utf-8").split("\nrelease-check:\n", 1)[1].split("\n\n", 1)[0]
    steps = [line.strip() for line in recipe.splitlines()]
    assert steps.index("$(MAKE) repro-check") == steps.index("$(MAKE) release-archive") + 1


def test_release_check_runs_every_step_the_runbook_names() -> None:
    recipe = (ROOT / "Makefile").read_text(encoding="utf-8").split("\nrelease-check:\n", 1)[1].split("\n\n", 1)[0]
    assert re.findall(r"^\t\$\(MAKE\) (\S+)$", recipe, flags=re.M) == [
        "lint", "test", "acceptance", "contract-smoke", "release-archive", "repro-check"]
    for command in ("generate-rule-packs.py --check", "generate-report-tokens.py --check", "generate-field-names.py --check",
                    "oss-taint-scan.sh", "gitleaks"):
        assert command in recipe, command


# A taint scan that could not list or read the files must not say "clean".
@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
def test_the_taint_scan_is_clean_only_after_it_searched_every_file(tmp_path: Path) -> None:
    (tmp_path / "scripts").mkdir()
    script = shutil.copy2(ROOT / "scripts" / "oss-taint-scan.sh", tmp_path / "scripts")

    def scan() -> tuple[int, bool]:
        done = subprocess.run(["bash", str(script)], env=_env(GIT_CEILING_DIRECTORIES=str(tmp_path.parent)),
                              capture_output=True, text=True, timeout=60)
        return done.returncode, "clean" in done.stdout

    assert scan() == (2, False)  # no Git data
    _git(tmp_path, "init", "-q")
    assert scan() == (2, False)  # nothing listed
    (tmp_path / "a file.txt").write_text("plain\n", encoding="utf-8")
    _git(tmp_path, "add", ".")
    assert scan() == (0, True)
    (tmp_path / "marked.txt").write_text("see docs/" + "research\n", encoding="utf-8")
    _git(tmp_path, "add", ".")
    assert scan() == (1, False)
    (tmp_path / "marked.txt").unlink()  # listed, but it cannot be read
    assert scan() == (2, False)
