"""auditex verify: checks downloaded release files against SHA256SUMS, the SBOM, the signed tag and PEP 740 provenance.

Every value here is constructed: throwaway keys and certificates made in the test, no real release files.
"""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import lzma
import os
import shutil
import subprocess
import sys
import types
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from auditex import cli as product_cli
from auditex import release_verify
from azure_tenant_audit.secret_hygiene import SENSITIVE_ARG_FLAGS

VERSION = "9.8.7"
WHEEL = f"auditex-{VERSION}-py3-none-any.whl"
SDIST = f"auditex-{VERSION}.tar.gz"
SBOM = f"{WHEEL}.cdx.json"
SDIST_SBOM = f"{SDIST}.cdx.json"
GENUINE = Path(__file__).parent / "fixtures" / "pypi-provenance"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _release(tmp_path: Path, *, sbom: bool = False, sums: bool = True) -> Path:
    folder = tmp_path / "dl"
    folder.mkdir()
    (folder / WHEEL).write_bytes(b"constructed wheel bytes")
    (folder / SDIST).write_bytes(b"constructed sdist bytes")
    names = [WHEEL, SDIST]
    if sbom:
        for name, sbom_name in ((WHEEL, SBOM), (SDIST, SDIST_SBOM)):
            digest = _sha((folder / name).read_bytes())
            doc = {"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {"component": {
                "type": "library", "name": "auditex", "version": VERSION,
                "hashes": [{"alg": "SHA-256", "content": digest}]}}}
            (folder / sbom_name).write_text(json.dumps(doc), encoding="utf-8")
            names.append(sbom_name)
    if sums:
        lines = [f"{_sha((folder / name).read_bytes())}  {name}" for name in sorted(names)]
        (folder / "SHA256SUMS").write_text("\n".join(lines) + "\n", encoding="ascii")
    return folder


def _run(argv: list[str], capsys) -> tuple[int, dict]:
    code = product_cli.main(["verify", *argv, "--json"])
    out = capsys.readouterr().out
    return code, json.loads(out)


def _statuses(payload: dict, check: str) -> dict[str, str]:
    return {row["subject"]: row["status"] for row in payload["checks"] if row["check"] == check}


@pytest.fixture(autouse=True)
def _no_git_checkout(monkeypatch, tmp_path):
    # Run from a folder that is not a git checkout, so the tag check is "not checked" unless a test builds a repo.
    plain = tmp_path / "cwd"
    plain.mkdir()
    monkeypatch.chdir(plain)
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path))


# --- SHA256SUMS ---------------------------------------------------------------------------------------------------

def test_folder_with_matching_unsigned_sums_is_consistent_not_verified(tmp_path, capsys) -> None:
    # SHA256SUMS next to the files is unsigned: a match proves they agree with it, not that they are the release.
    folder = _release(tmp_path)
    code, payload = _run([str(folder)], capsys)
    assert code == 2, payload
    assert payload["status"] == "not_checked"
    assert payload["exit_code"] == 2
    assert payload["authenticated"] == []
    assert _statuses(payload, "sha256") == {WHEEL: "partial", SDIST: "partial"}
    assert payload["version"] == VERSION
    # Only names, never the folder path, leave in the report.
    assert str(tmp_path) not in json.dumps(payload)


def test_single_wheel_uses_sums_alongside(tmp_path, capsys) -> None:
    folder = _release(tmp_path)
    code, payload = _run([str(folder / WHEEL)], capsys)
    assert code == 2
    assert _statuses(payload, "sha256") == {WHEEL: "partial"}


def test_tampered_wheel_is_a_mismatch(tmp_path, capsys) -> None:
    folder = _release(tmp_path)
    (folder / WHEEL).write_bytes(b"swapped wheel bytes")
    code, payload = _run([str(folder)], capsys)
    assert code == 1
    assert payload["status"] == "mismatch"
    assert _statuses(payload, "sha256")[WHEEL] == "mismatch"


def test_missing_sums_cannot_check(tmp_path, capsys) -> None:
    folder = _release(tmp_path, sums=False)
    code, payload = _run([str(folder)], capsys)
    assert code == 2
    assert payload["status"] == "not_checked"
    rows = [row for row in payload["checks"] if row["check"] == "sha256"]
    assert {row["status"] for row in rows} == {"not_checked"}
    assert all(len(row["sha256"]) == 64 for row in rows)


def test_explicit_sums_path(tmp_path, capsys) -> None:
    folder = _release(tmp_path)
    moved = tmp_path / "elsewhere.sums"
    (folder / "SHA256SUMS").rename(moved)
    code, payload = _run([str(folder), "--sums", str(moved)], capsys)
    assert code == 2, payload
    assert _statuses(payload, "sha256") == {WHEEL: "partial", SDIST: "partial"}


def test_file_not_listed_cannot_check(tmp_path, capsys) -> None:
    folder = _release(tmp_path)
    sums = folder / "SHA256SUMS"
    sums.write_text("".join(line + "\n" for line in sums.read_text().splitlines() if WHEEL not in line))
    code, payload = _run([str(folder)], capsys)
    assert code == 2
    assert _statuses(payload, "sha256") == {WHEEL: "not_checked", SDIST: "partial"}


@pytest.mark.parametrize("body", [
    "not a sums line\n",
    f"{'a' * 64}  {WHEEL}\n{'b' * 64}  {WHEEL}\n",
])
def test_malformed_or_conflicting_sums_cannot_check(tmp_path, capsys, body) -> None:
    folder = _release(tmp_path)
    (folder / "SHA256SUMS").write_text(body)
    code, payload = _run([str(folder)], capsys)
    assert code == 2
    assert set(_statuses(payload, "sha256").values()) == {"not_checked"}


def test_binary_mode_and_bsd_sums_lines(tmp_path, capsys) -> None:
    folder = _release(tmp_path)
    wheel = _sha((folder / WHEEL).read_bytes())
    sdist = _sha((folder / SDIST).read_bytes())
    (folder / "SHA256SUMS").write_text(f"{wheel.upper()} *dist/{WHEEL}\nSHA256 ({SDIST}) = {sdist}\n")
    code, payload = _run([str(folder)], capsys)
    assert _statuses(payload, "sha256") == {WHEEL: "partial", SDIST: "partial"}, payload


@pytest.mark.parametrize("name", ["missing.whl", "notes.txt"])
def test_target_that_is_not_a_release_file_cannot_check(tmp_path, capsys, name) -> None:
    folder = _release(tmp_path)
    (folder / "notes.txt").write_text("x")
    code, payload = _run([str(folder / name)], capsys)
    assert code == 2
    assert payload["status"] == "not_checked"


def test_empty_folder_cannot_check(tmp_path, capsys) -> None:
    (tmp_path / "empty").mkdir()
    code, payload = _run([str(tmp_path / "empty")], capsys)
    assert code == 2


def test_text_output_names_each_result(tmp_path, capsys) -> None:
    folder = _release(tmp_path)
    (folder / WHEEL).write_bytes(b"swapped")
    code = product_cli.main(["verify", str(folder)])
    out = capsys.readouterr().out
    assert code == 1
    assert "MISMATCH" in out and WHEEL in out and "exit 1" in out
    assert str(tmp_path) not in out


def test_verify_never_writes_into_the_release_folder(tmp_path, capsys) -> None:
    folder = _release(tmp_path, sbom=True)
    before = {path.name: path.stat().st_mtime_ns for path in folder.iterdir()}
    _run([str(folder)], capsys)
    assert {path.name: path.stat().st_mtime_ns for path in folder.iterdir()} == before


# --- SBOM ---------------------------------------------------------------------------------------------------------

def test_sbom_listed_in_unsigned_sums_is_only_partial(tmp_path, capsys) -> None:
    folder = _release(tmp_path, sbom=True)
    code, payload = _run([str(folder), "--require", "sbom"], capsys)
    assert code == 2, payload
    assert _statuses(payload, "sbom") == {SBOM: "partial", SDIST_SBOM: "partial"}


def test_sbom_hash_mismatch(tmp_path, capsys) -> None:
    folder = _release(tmp_path, sbom=True)
    doc = json.loads((folder / SBOM).read_text())
    doc["components"] = [{"type": "library", "name": "planted"}]
    (folder / SBOM).write_text(json.dumps(doc))
    code, payload = _run([str(folder)], capsys)
    assert code == 1
    assert _statuses(payload, "sbom") == {SBOM: "mismatch", SDIST_SBOM: "partial"}


def test_sbom_for_another_version_is_a_mismatch(tmp_path, capsys) -> None:
    folder = _release(tmp_path, sbom=True)
    doc = json.loads((folder / SBOM).read_text())
    doc["metadata"]["component"]["version"] = "0.0.1"
    (folder / SBOM).write_text(json.dumps(doc))
    lines = [f"{_sha((folder / name).read_bytes())}  {name}" for name in (WHEEL, SDIST, SBOM, SDIST_SBOM)]
    (folder / "SHA256SUMS").write_text("\n".join(lines) + "\n")
    code, payload = _run([str(folder)], capsys)
    assert code == 1
    assert _statuses(payload, "sbom") == {SBOM: "mismatch", SDIST_SBOM: "partial"}


def test_missing_sbom_is_reported_and_only_fails_when_required(tmp_path, capsys, signed_repo) -> None:
    folder = _release(tmp_path, sums=False)
    signed_repo.tag(f"v{VERSION}", message=_tag_message(folder))
    code, payload = _run([str(folder), "--repo", str(signed_repo.repo), "--allowed-signers", str(signed_repo.allowed)],
                         capsys)
    assert code == 0, payload
    assert set(_statuses(payload, "sbom").values()) == {"not_checked"}
    code, payload = _run([str(folder), "--repo", str(signed_repo.repo), "--allowed-signers", str(signed_repo.allowed),
                          "--require", "sbom"], capsys)
    assert code == 2


# --- signed tag ---------------------------------------------------------------------------------------------------

def _git_env(home: Path) -> dict[str, str]:
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update(HOME=str(home), GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, LC_ALL="C")
    return env


def _git(repo: Path, env: dict[str, str], *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=Constructed", "-c", "user.email=c@example.invalid",
                    "-c", "gpg.ssh.program=ssh-keygen", "-c", "tag.gpgSign=false", *args],
                   check=True, env=env, capture_output=True)


@pytest.fixture
def signed_repo(tmp_path, monkeypatch):
    if not shutil.which("git") or not shutil.which("ssh-keygen"):
        pytest.skip("git and ssh-keygen are needed for the tag check")
    keys = tmp_path / "keys"
    keys.mkdir()
    for name in ("release", "other"):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", str(keys / name)],
                       check=True, stdin=subprocess.DEVNULL)
    home = tmp_path / "home"
    home.mkdir()
    env = _git_env(home)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    monkeypatch.delenv("GIT_CEILING_DIRECTORIES", raising=False)
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, env, "init", "-q")
    _git(repo, env, "commit", "-q", "--allow-empty", "-m", "constructed")
    allowed = tmp_path / "allowed_signers"
    allowed.write_text(f'release namespaces="git" {(keys / "release.pub").read_text()}')

    def tag(name: str, *, key: str | None = "release", annotated: bool = True, message: str | None = None) -> None:
        if key:
            _git(repo, env, "-c", "gpg.format=ssh", "-c", f"user.signingkey={keys / (key + '.pub')}",
                 "tag", "-s", name, "-m", message or name)
        elif annotated:
            _git(repo, env, "tag", "-a", name, "-m", name)
        else:
            _git(repo, env, "tag", name)

    return types.SimpleNamespace(repo=repo, allowed=allowed, tag=tag, env=env)


def test_signed_tag_verifies_and_reports_signer(tmp_path, capsys, signed_repo) -> None:
    folder = _release(tmp_path)
    signed_repo.tag(f"v{VERSION}", message=_tag_message(folder))
    code, payload = _run([str(folder), "--repo", str(signed_repo.repo), "--allowed-signers",
                          str(signed_repo.allowed), "--require", "tag"], capsys)
    assert code == 0, payload
    (row,) = [row for row in payload["checks"] if row["check"] == "tag"]
    assert row["status"] == "verified"
    assert row["subject"] == f"v{VERSION}"
    assert row["signer"] == "release"
    assert row["key"].startswith("SHA256:")
    assert len(row["commit"]) >= 40


def test_tag_from_current_checkout(tmp_path, capsys, signed_repo, monkeypatch) -> None:
    folder = _release(tmp_path)
    signed_repo.tag(f"v{VERSION}", message=_tag_message(folder))
    (signed_repo.repo / "pyproject.toml").write_text('[project]\nname = "auditex"\n')
    monkeypatch.chdir(signed_repo.repo)
    code, payload = _run([str(folder), "--allowed-signers", str(signed_repo.allowed)], capsys)
    assert code == 0, payload
    assert _statuses(payload, "tag") == {f"v{VERSION}": "verified"}


@pytest.mark.parametrize("pyproject", [None, '[project]\nname = "another-project"\n', "not toml ["])
def test_a_tag_of_another_project_in_the_current_folder_is_not_judged(tmp_path, capsys, monkeypatch, pyproject) -> None:
    if not shutil.which("git"):
        pytest.skip("git is needed")
    repo = tmp_path / "repo"
    repo.mkdir()
    env = _git_env(tmp_path)
    _git(repo, env, "init", "-q")
    _git(repo, env, "commit", "-q", "--allow-empty", "-m", "constructed")
    _git(repo, env, "tag", f"v{VERSION}")
    if pyproject is not None:
        (repo / "pyproject.toml").write_text(pyproject)
    folder = _release(tmp_path)
    monkeypatch.chdir(repo)
    code, payload = _run([str(folder)], capsys)
    assert code == 2, payload
    assert _statuses(payload, "tag") == {f"v{VERSION}": "not_checked"}
    # A checkout the operator names is judged as asked.
    code, payload = _run([str(folder), "--repo", str(repo)], capsys)
    assert code == 1 and _statuses(payload, "tag") == {f"v{VERSION}": "mismatch"}


@pytest.mark.parametrize("kind", ["other-key", "unsigned", "lightweight"])
def test_bad_tags_are_mismatches(tmp_path, capsys, signed_repo, kind) -> None:
    if kind == "other-key":
        signed_repo.tag(f"v{VERSION}", key="other")
    else:
        signed_repo.tag(f"v{VERSION}", key=None, annotated=kind == "unsigned")
    folder = _release(tmp_path)
    code, payload = _run([str(folder), "--repo", str(signed_repo.repo), "--allowed-signers",
                          str(signed_repo.allowed)], capsys)
    assert code == 1, payload
    assert _statuses(payload, "tag") == {f"v{VERSION}": "mismatch"}


def test_tampered_tag_object_is_a_mismatch(tmp_path, capsys, signed_repo) -> None:
    signed_repo.tag("v0.0.0")
    repo, env = signed_repo.repo, signed_repo.env
    body = subprocess.run(["git", "-C", str(repo), "cat-file", "tag", "v0.0.0"], check=True, env=env,
                          capture_output=True).stdout
    forged = body.replace(b"tag v0.0.0\n", f"tag v{VERSION}\n".encode())
    obj = subprocess.run(["git", "-C", str(repo), "hash-object", "-t", "tag", "-w", "--stdin"], input=forged,
                         check=True, env=env, capture_output=True).stdout.decode().strip()
    subprocess.run(["git", "-C", str(repo), "update-ref", f"refs/tags/v{VERSION}", obj], check=True, env=env)
    folder = _release(tmp_path)
    code, payload = _run([str(folder), "--repo", str(repo), "--allowed-signers", str(signed_repo.allowed)], capsys)
    assert code == 1, payload


def test_missing_tag_is_not_checked(tmp_path, capsys, signed_repo) -> None:
    folder = _release(tmp_path)
    code, payload = _run([str(folder), "--repo", str(signed_repo.repo), "--allowed-signers",
                          str(signed_repo.allowed)], capsys)
    assert code == 2
    assert _statuses(payload, "tag") == {f"v{VERSION}": "not_checked"}
    code, payload = _run([str(folder), "--repo", str(signed_repo.repo), "--require", "tag"], capsys)
    assert code == 2


@pytest.mark.parametrize("stage", ["type", "object", "commit", "body"])
@pytest.mark.parametrize("failure", ["timeout", "os-error", "exit-status"])
def test_intermediate_git_failures_are_not_checked(tmp_path, capsys, monkeypatch, stage, failure) -> None:
    folder = _release(tmp_path)
    checkout = tmp_path / "constructed-private-checkout"
    tag_ref = f"refs/tags/v{VERSION}"
    object_id = "a" * 40
    steps = {
        "checkout": (("rev-parse", "--show-toplevel"), str(checkout)),
        "type": (("cat-file", "-t", tag_ref), "tag"),
        "object": (("rev-parse", "--verify", "--quiet", tag_ref), object_id),
        "commit": (("rev-parse", f"{object_id}^{{commit}}"), "b" * 40),
        "body": (("cat-file", "tag", object_id), "constructed tag body"),
    }
    seen = []
    pending = iter(steps.items())
    private_detail = f"git internal output containing {checkout} and constructed private diagnostics"

    def fake_git(repo, *args, **kwargs):
        name, (expected, stdout) = next(pending)
        assert repo == checkout and args == expected
        seen.append(name)
        if name != stage:
            return subprocess.CompletedProcess(args, 0, stdout, "")
        if failure == "timeout":
            raise subprocess.TimeoutExpired([str(repo), *args], 1, stderr=private_detail)
        if failure == "os-error":
            raise OSError(private_detail)
        return subprocess.CompletedProcess(args, 1, "", private_detail)

    monkeypatch.setattr(release_verify, "_git", fake_git)
    monkeypatch.setattr(release_verify.shutil, "which", lambda name: name)

    code, payload = _run([str(folder), "--repo", str(checkout), "--require", "tag"], capsys)

    assert code == payload["exit_code"] == 2
    [row] = [row for row in payload["checks"] if row["check"] == "tag"]
    assert (row["subject"], row["status"]) == (f"v{VERSION}", "not_checked")
    assert str(checkout) not in row["detail"] and "constructed private diagnostics" not in row["detail"]
    if failure == "timeout":
        assert row["detail"] == "git timed out while reading the release tag"
    elif failure == "os-error":
        assert row["detail"] == "git could not run while reading the release tag"
    assert seen == list(steps)[:list(steps).index(stage) + 1]


def test_outside_a_checkout_the_tag_is_not_checked(tmp_path, capsys) -> None:
    folder = _release(tmp_path)
    code, payload = _run([str(folder)], capsys)
    assert code == 2
    (row,) = [row for row in payload["checks"] if row["check"] == "tag"]
    assert row["status"] == "not_checked"
    assert "git checkout" in row["detail"]


def test_missing_git_is_not_checked(tmp_path, capsys, monkeypatch) -> None:
    folder = _release(tmp_path)
    monkeypatch.setattr(release_verify.shutil, "which", lambda name: None)
    code, payload = _run([str(folder), "--repo", str(tmp_path)], capsys)
    assert code == 2
    (row,) = [row for row in payload["checks"] if row["check"] == "tag"]
    assert row["status"] == "not_checked" and "install git" in row["detail"]


def test_default_trust_is_the_pinned_release_key(tmp_path, capsys, signed_repo) -> None:
    # Without --allowed-signers the built-in release key decides; a throwaway key is not it.
    signed_repo.tag(f"v{VERSION}")
    folder = _release(tmp_path)
    code, payload = _run([str(folder), "--repo", str(signed_repo.repo)], capsys)
    assert code == 1, payload
    assert release_verify.RELEASE_SIGNERS and all(key.startswith("ssh-ed25519 ") for _, key in
                                                   release_verify.RELEASE_SIGNERS)


# --- H2: the signed tag carries the release file list --------------------------------------------------------------

def _tag_message(folder: Path, names: list[str] | None = None, *, digests: dict[str, str] | None = None) -> str:
    # The format the release step writes (scripts/release-tag.py): SHA256SUMS lines between two marker lines.
    names = names if names is not None else sorted(path.name for path in folder.iterdir() if path.name != "SHA256SUMS")
    digests = digests or {}
    lines = [f"{digests.get(name) or _sha((folder / name).read_bytes())}  {name}" for name in names]
    return (f"Auditex {VERSION}\n\n-----BEGIN AUDITEX SHA256SUMS-----\n" + "\n".join(lines)
            + "\n-----END AUDITEX SHA256SUMS-----\n")


def _signed_args(signed_repo) -> list[str]:
    return ["--repo", str(signed_repo.repo), "--allowed-signers", str(signed_repo.allowed)]


@pytest.mark.parametrize("scenario,headline,exit_code,check,detail", [
    ("sbom", "AUTHENTICATED; REQUIRED CHECK INCOMPLETE: sbom", 2, "sbom", "no CycloneDX SBOM"),
    ("attestation", "AUTHENTICATED; REQUIRED CHECK INCOMPLETE: attestation", 2, "attestation", "no PEP 740 provenance"),
    ("unsigned", "CONSISTENT, NOT AUTHENTICATED", 2, "sha256", "SHA256SUMS"),
    ("verified", "VERIFIED", 0, "tag", "file(s) match"),
    ("mismatch", "MISMATCH", 1, "sha256", "SHA-256 differs from the signed tag"),
])
def test_text_and_json_agree_on_verification_outcomes(tmp_path, capsys, signed_repo, scenario, headline,
                                                       exit_code, check, detail) -> None:
    folder = _release(tmp_path, sums=scenario == "unsigned")
    args = [str(folder)]
    if scenario != "unsigned":
        signed_repo.tag(f"v{VERSION}", message=_tag_message(folder))
        args += _signed_args(signed_repo)
    if scenario in {"sbom", "attestation"}:
        args += ["--require", scenario]
    if scenario == "mismatch":
        (folder / WHEEL).write_bytes(b"swapped")
    code, payload = _run(args, capsys)
    text_code = product_cli.main(["verify", *args])
    output = capsys.readouterr().out
    assert code == text_code == payload["exit_code"] == exit_code
    assert output.startswith(f"auditex verify: {headline} (exit {exit_code})\n")
    assert any(detail in row["detail"] for row in payload["checks"] if row["check"] == check)
    assert detail in output
    assert payload["authenticated"] == ([] if scenario == "unsigned" or scenario == "mismatch" else [WHEEL, SDIST])


def test_consistent_but_unsigned_files_are_not_verified_even_with_a_genuine_tag(tmp_path, capsys, signed_repo) -> None:
    # Review M20 H2: junk plus a SHA256SUMS made for it, next to a genuinely signed tag that lists no files, passed.
    signed_repo.tag(f"v{VERSION}")
    folder = _release(tmp_path)
    code, payload = _run([str(folder), *_signed_args(signed_repo), "--require", "tag"], capsys)
    assert code == 2, payload
    assert _statuses(payload, "tag") == {f"v{VERSION}": "partial"}
    code, payload = _run([str(folder), *_signed_args(signed_repo)], capsys)
    assert code == 2, payload
    assert set(_statuses(payload, "sha256").values()) == {"partial"}
    code = product_cli.main(["verify", str(folder), *_signed_args(signed_repo)])
    assert "CONSISTENT, NOT AUTHENTICATED (exit 2)" in capsys.readouterr().out


def test_files_matching_the_list_in_the_signed_tag_verify_without_sha256sums(tmp_path, capsys, signed_repo) -> None:
    # A PyPI download (wheel and sdist only, no SHA256SUMS) plus a checkout holding the signed tag is enough.
    folder = _release(tmp_path, sums=False)
    signed_repo.tag(f"v{VERSION}", message=_tag_message(folder))
    code, payload = _run([str(folder), *_signed_args(signed_repo), "--require", "tag"], capsys)
    assert code == 0, payload
    assert _statuses(payload, "sha256") == {WHEEL: "verified", SDIST: "verified"}
    assert _statuses(payload, "tag") == {f"v{VERSION}": "verified"}
    assert payload["authenticated"] == [WHEEL, SDIST]


def test_files_contradicting_the_signed_list_are_a_mismatch_whatever_sha256sums_says(tmp_path, capsys,
                                                                                    signed_repo) -> None:
    folder = _release(tmp_path, sums=False)
    signed_repo.tag(f"v{VERSION}", message=_tag_message(folder))
    (folder / WHEEL).write_bytes(b"EVIL")
    (folder / "SHA256SUMS").write_text(
        "".join(f"{_sha((folder / name).read_bytes())}  {name}\n" for name in (WHEEL, SDIST)))
    code, payload = _run([str(folder), *_signed_args(signed_repo)], capsys)
    assert code == 1, payload
    assert _statuses(payload, "sha256")[WHEEL] == "mismatch"
    assert _statuses(payload, "tag") == {f"v{VERSION}": "mismatch"}


def test_a_file_the_signed_tag_does_not_list_is_a_mismatch(tmp_path, capsys, signed_repo) -> None:
    folder = _release(tmp_path, sums=False)
    signed_repo.tag(f"v{VERSION}", message=_tag_message(folder, [SDIST]))
    code, payload = _run([str(folder), *_signed_args(signed_repo)], capsys)
    assert code == 1, payload
    assert _statuses(payload, "tag") == {f"v{VERSION}": "mismatch"}


def test_a_signed_tag_object_for_another_version_is_a_mismatch(tmp_path, capsys, signed_repo) -> None:
    # A genuine, correctly signed tag object for another release, placed under this release's ref.
    folder = _release(tmp_path, sums=False)
    signed_repo.tag("v0.0.1", message=_tag_message(folder))
    repo, env = signed_repo.repo, signed_repo.env
    obj = subprocess.run(["git", "-C", str(repo), "rev-parse", "refs/tags/v0.0.1"], check=True, env=env,
                         capture_output=True, text=True).stdout.strip()
    subprocess.run(["git", "-C", str(repo), "update-ref", f"refs/tags/v{VERSION}", obj], check=True, env=env)
    code, payload = _run([str(folder), *_signed_args(signed_repo)], capsys)
    assert code == 1, payload
    assert _statuses(payload, "tag") == {f"v{VERSION}": "mismatch"}


def test_sbom_is_verified_only_through_the_signed_list(tmp_path, capsys, signed_repo) -> None:
    folder = _release(tmp_path, sbom=True)
    code, payload = _run([str(folder), "--require", "sbom"], capsys)
    assert code == 2, payload
    assert _statuses(payload, "sbom") == {SBOM: "partial", SDIST_SBOM: "partial"}
    signed_repo.tag(f"v{VERSION}", message=_tag_message(folder))
    code, payload = _run([str(folder), *_signed_args(signed_repo), "--require", "sbom", "--require", "tag"], capsys)
    assert code == 0, payload
    assert _statuses(payload, "sbom") == {SBOM: "verified", SDIST_SBOM: "verified"}


@pytest.mark.parametrize("target,present,missing", [("folder", SBOM, SDIST), ("wheel", SDIST_SBOM, WHEEL)])
def test_required_sbom_needs_one_for_every_checked_file(tmp_path, capsys, signed_repo, target, present, missing) -> None:
    folder = _release(tmp_path, sbom=True, sums=False)
    signed_repo.tag(f"v{VERSION}", message=_tag_message(folder))
    for name in {SBOM, SDIST_SBOM} - {present}:
        (folder / name).unlink()
    path = folder if target == "folder" else folder / WHEEL
    code, payload = _run([str(path), *_signed_args(signed_repo), "--require", "sbom"], capsys)
    assert code == 2, payload
    assert _statuses(payload, "sbom") == {present: "verified", missing: "not_checked"}
    assert missing in payload["authenticated"]


def test_an_sbom_under_another_name_covers_the_file_whose_digest_it_gives(tmp_path) -> None:
    folder = _release(tmp_path, sbom=True, sums=False)
    digests = {name: _sha((folder / name).read_bytes()) for name in (WHEEL, SDIST)}
    saved = folder / "saved-sbom.json"
    (folder / SBOM).rename(saved)
    _, covers = release_verify.check_sbom(saved, None, "", {VERSION}, None, digests)
    assert covers == {WHEEL}


@pytest.mark.parametrize("body", [
    json.dumps({"bomFormat": "CycloneDX", "metadata": metadata}) for metadata in (
        [], ["x"], "x", {"component": "auditex"}, {"component": [1]}, {"component": {"name": "auditex", "version": [1]}},
        {"component": {"name": {"a": 1}, "version": VERSION}},
        {"component": {"name": "auditex", "version": VERSION, "hashes": 5}})
] + ["[" * 200_000, "9" * 5000, "[]"], ids=["metadata-empty-list", "metadata-list", "metadata-text", "component-text",
      "component-list", "version-list", "name-object", "hashes-number", "deep-nesting", "long-number", "list"])
def test_odd_sbom_shapes_are_not_checked_and_never_crash(tmp_path, capsys, body) -> None:
    folder = _release(tmp_path)
    (folder / SBOM).write_text(body)
    code, payload = _run([str(folder)], capsys)
    assert code == 2, payload
    assert _statuses(payload, "sbom")[SBOM] == "not_checked"
    assert _statuses(payload, "sha256") == {WHEEL: "partial", SDIST: "partial"}


def test_sbom_naming_another_artefact_digest_is_a_mismatch(tmp_path, capsys) -> None:
    # Review M20 L4: the wheel's SBOM saved under the sdist SBOM name.
    folder = _release(tmp_path)
    wheel_digest = _sha((folder / WHEEL).read_bytes())
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.6",
           "metadata": {"component": {"type": "application", "name": "auditex", "version": VERSION,
                                      "hashes": [{"alg": "SHA-256", "content": wheel_digest}]}}}
    name = f"{SDIST}.cdx.json"
    (folder / name).write_text(json.dumps(doc))
    with (folder / "SHA256SUMS").open("a") as handle:
        handle.write(f"{_sha((folder / name).read_bytes())}  {name}\n")
    code, payload = _run([str(folder)], capsys)
    assert code == 1, payload
    assert _statuses(payload, "sbom") == {name: "mismatch"}


# --- PEP 740 provenance -------------------------------------------------------------------------------------------

def _der_utf8(value: str) -> bytes:
    raw = value.encode()
    assert len(raw) < 128
    return b"\x0c" + bytes([len(raw)]) + raw


_GITHUB_ISSUER = "https://token.actions.githubusercontent.com"


def _attestation(name: str, digest: str, *, repository: str | None = "magrathean-uk/auditex",
                 ref: str | None = f"refs/tags/v{VERSION}", tamper: bool = False, issuer: str | None = _GITHUB_ISSUER,
                 workflow: str | None = "publish.yml", config_ref: str | None = None,
                 environment: str | None = "pypi") -> dict:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "constructed")])
    now = dt.datetime.now(dt.UTC)
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
               .serial_number(1).not_valid_before(now).not_valid_after(now + dt.timedelta(minutes=10)))
    config = (f"https://github.com/{repository or 'magrathean-uk/auditex'}/.github/workflows/{workflow}"
              f"@{config_ref or ref}") if workflow else None
    for oid, value in (("1.3.6.1.4.1.57264.1.8", issuer),
                       ("1.3.6.1.4.1.57264.1.12", repository and f"https://github.com/{repository}"),
                       ("1.3.6.1.4.1.57264.1.14", ref), ("1.3.6.1.4.1.57264.1.18", config),
                       ("1.3.6.1.4.1.57264.1.23", environment)):
        if value is not None:
            builder = builder.add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier(oid), _der_utf8(value)),
                                            False)
    cert = builder.sign(key, hashes.SHA256())
    statement = json.dumps({"_type": "https://in-toto.io/Statement/v1",
                            "subject": [{"name": name, "digest": {"sha256": digest}}],
                            "predicateType": "https://docs.pypi.org/attestations/publish/v1",
                            "predicate": None}).encode()
    payload_type = b"application/vnd.in-toto+json"
    pae = b"DSSEv1 %d %s %d %s" % (len(payload_type), payload_type, len(statement), statement)
    signature = key.sign(pae, ec.ECDSA(hashes.SHA256()))
    if tamper:
        statement = statement.replace(b"publish/v1", b"publish/v2")
    return {"version": 1,
            "verification_material": {"certificate": base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode(),
                                      "transparency_entries": []},
            "envelope": {"statement": base64.b64encode(statement).decode(), "signature": base64.b64encode(signature).decode()}}


def _provenance(name: str, digest: str, *, publisher_repo: str = "magrathean-uk/auditex",
                publisher: dict | None = None, **kwargs) -> dict:
    if publisher is None:
        publisher = {"kind": "GitHub", "repository": publisher_repo, "workflow": "publish.yml", "environment": "pypi"}
    return {"version": 1, "attestation_bundles": [{
        "publisher": publisher, "attestations": [_attestation(name, digest, **kwargs)]}]}


@pytest.fixture
def no_pypi_attestations(monkeypatch):
    monkeypatch.setitem(sys.modules, "pypi_attestations", None)


def _write_provenance(folder: Path, name: str, doc: dict) -> None:
    (folder / f"{name}.provenance").write_text(json.dumps(doc))


def test_provenance_alongside_is_partly_checked_without_the_optional_package(tmp_path, capsys, no_pypi_attestations) -> None:
    folder = _release(tmp_path)
    _write_provenance(folder, WHEEL, _provenance(WHEEL, _sha((folder / WHEEL).read_bytes())))
    code, payload = _run([str(folder)], capsys)
    assert code == 2, payload
    rows = {row["subject"]: row for row in payload["checks"] if row["check"] == "attestation"}
    assert rows[WHEEL]["status"] == "partial"
    assert "install pypi-attestations" in rows[WHEEL]["detail"]
    assert rows[WHEEL]["repository"] == "https://github.com/magrathean-uk/auditex"
    assert rows[SDIST]["status"] == "not_checked"
    code, payload = _run([str(folder / WHEEL), "--require", "attestation"], capsys)
    assert code == 2


@pytest.mark.parametrize("change", ["digest", "name", "signature", "cert-repo", "publisher-repo", "ref"])
def test_provenance_contradictions_are_mismatches(tmp_path, capsys, no_pypi_attestations, change) -> None:
    folder = _release(tmp_path)
    digest = _sha((folder / WHEEL).read_bytes())
    kwargs: dict = {}
    if change == "digest":
        digest = "0" * 64
    elif change == "name":
        kwargs["name_override"] = SDIST
    elif change == "signature":
        kwargs["tamper"] = True
    elif change == "cert-repo":
        kwargs["repository"] = "someone/fork"
    elif change == "publisher-repo":
        kwargs["publisher_repo"] = "someone/fork"
    elif change == "ref":
        kwargs["ref"] = "refs/tags/v0.0.1"
    name = kwargs.pop("name_override", WHEEL)
    _write_provenance(folder, WHEEL, _provenance(name, digest, **kwargs))
    code, payload = _run([str(folder / WHEEL)], capsys)
    assert code == 1, payload
    assert _statuses(payload, "attestation") == {WHEEL: "mismatch"}


def test_bare_attestation_file_and_explicit_provenance(tmp_path, capsys, no_pypi_attestations) -> None:
    folder = _release(tmp_path)
    digest = _sha((folder / WHEEL).read_bytes())
    (folder / f"{WHEEL}.publish.attestation").write_text(json.dumps(_attestation(WHEEL, digest)))
    code, payload = _run([str(folder / WHEEL)], capsys)
    assert code == 2 and _statuses(payload, "attestation") == {WHEEL: "partial"}
    other = tmp_path / "saved.json"
    other.write_text(json.dumps(_provenance(WHEEL, "1" * 64)))
    code, payload = _run([str(folder / WHEEL), "--provenance", str(other)], capsys)
    assert code == 1


def test_explicit_provenance_needs_a_single_file(tmp_path, capsys) -> None:
    folder = _release(tmp_path)
    other = tmp_path / "saved.json"
    other.write_text("{}")
    with pytest.raises(SystemExit) as exc:
        product_cli.main(["verify", str(folder), "--provenance", str(other)])
    assert exc.value.code == 2
    assert "--provenance" in capsys.readouterr().err


def test_unreadable_provenance_is_not_checked(tmp_path, capsys, no_pypi_attestations) -> None:
    folder = _release(tmp_path)
    (folder / f"{WHEEL}.provenance").write_text("{not json")
    code, payload = _run([str(folder / WHEEL)], capsys)
    assert code == 2
    assert _statuses(payload, "attestation") == {WHEEL: "not_checked"}


@pytest.mark.parametrize("doc", [
    {"attestation_bundles": [{"publisher": None, "attestations": [{"envelope": {}, "verification_material": "x"}]}]},
    {"attestation_bundles": [{"attestations": [{"envelope": {"statement": base64.b64encode(json.dumps(
        {"subject": [{"name": WHEEL, "digest": "flat"}]}).encode()).decode(), "signature": ""},
        "verification_material": {}}]}]},
    {"attestation_bundles": [{"attestations": [{"envelope": {"statement": base64.b64encode(b"[]").decode(),
                                                             "signature": ""}, "verification_material": {}}]}]},
    {"attestation_bundles": [{"attestations": []}]},
    [],
])
def test_odd_provenance_shapes_never_crash(tmp_path, capsys, no_pypi_attestations, doc) -> None:
    folder = _release(tmp_path)
    _write_provenance(folder, WHEEL, doc)
    code, payload = _run([str(folder / WHEEL)], capsys)
    assert code in (1, 2)
    assert _statuses(payload, "attestation")[WHEEL] in ("not_checked", "mismatch")


class _FakeVerificationError(Exception):
    pass


def _fake_pypi_attestations(calls: list, *, fail: bool = False) -> types.ModuleType:
    module = types.ModuleType("pypi_attestations")

    class Distribution:
        def __init__(self, *, name, digest):
            self.name, self.digest = name, digest

    class Attestation:
        def __init__(self, raw):
            self.raw = raw

        @classmethod
        def model_validate(cls, raw):
            return cls(raw)

        def verify(self, identity, dist, *, staging=False, offline=False):
            calls.append((identity, dist.name, dist.digest, offline))
            if fail:
                raise _FakeVerificationError("constructed failure")
            return "https://docs.pypi.org/attestations/publish/v1", None

    module.Distribution, module.VerificationError = Distribution, _FakeVerificationError
    module.Attestation = Attestation
    return module


@pytest.fixture
def fake_policy(monkeypatch):
    # The real policy is built from sigstore-python, which is not a test dependency; record what was asked for.
    monkeypatch.setattr(release_verify, "_trusted_publisher_policy",
                        lambda repository, version: ("policy", repository, version))


@pytest.mark.parametrize("fail", [False, True])
def test_full_check_runs_offline_through_the_optional_package(tmp_path, capsys, monkeypatch, fail, fake_policy) -> None:
    calls: list = []
    monkeypatch.setitem(sys.modules, "pypi_attestations", _fake_pypi_attestations(calls, fail=fail))
    folder = _release(tmp_path)
    digest = _sha((folder / WHEEL).read_bytes())
    _write_provenance(folder, WHEEL, _provenance(WHEEL, digest))
    code, payload = _run([str(folder / WHEEL)], capsys)
    assert code == (1 if fail else 0), payload
    assert _statuses(payload, "attestation") == {WHEEL: "mismatch" if fail else "verified"}
    assert calls and calls[0][1:] == (WHEEL, digest, True)
    # The identity is this project's Trusted Publisher at this version's tag, never the document's own publisher.
    assert calls[0][0] == ("policy", "magrathean-uk/auditex", VERSION)


def test_a_verified_attestation_authenticates_a_pypi_download_alone(tmp_path, capsys, monkeypatch, fake_policy) -> None:
    calls: list = []
    monkeypatch.setitem(sys.modules, "pypi_attestations", _fake_pypi_attestations(calls))
    folder = _release(tmp_path, sums=False)
    _write_provenance(folder, WHEEL, _provenance(WHEEL, _sha((folder / WHEEL).read_bytes())))
    code, payload = _run([str(folder / WHEEL), "--require", "attestation"], capsys)
    assert code == 0, payload
    assert payload["authenticated"] == [WHEEL]


# --- H1: only this project's Trusted Publisher counts ---------------------------------------------------------------

@pytest.mark.parametrize("publisher", [
    {"kind": "Google", "email": "attacker@example.com"},
    {"kind": "CircleCI", "project_id": "x", "pipeline_definition_id": "y"},
    {"kind": "GitHub", "workflow": "publish.yml", "environment": "pypi"},
    {"kind": "GitHub", "repository": "magrathean-uk/auditex", "workflow": "release.yml", "environment": "pypi"},
    {"kind": "GitHub", "repository": "magrathean-uk/auditex", "workflow": "publish.yml", "environment": None},
    {"kind": "GitHub", "repository": "magrathean-uk/auditex", "workflow": "publish.yml", "environment": "staging"},
    {"kind": "GitLab", "repository": "magrathean-uk/auditex", "workflow_filepath": "publish.yml", "environment": "pypi"},
], ids=["google", "circleci", "github-no-repo", "other-workflow", "no-environment", "other-environment", "gitlab"])
def test_a_publisher_other_than_the_trusted_publisher_is_a_mismatch(tmp_path, capsys, monkeypatch, fake_policy,
                                                                     publisher) -> None:
    # A passing Sigstore check proves only that someone signed; the signer must be this project's publish workflow.
    calls: list = []
    monkeypatch.setitem(sys.modules, "pypi_attestations", _fake_pypi_attestations(calls))
    folder = _release(tmp_path)
    _write_provenance(folder, WHEEL, _provenance(WHEEL, _sha((folder / WHEEL).read_bytes()), publisher=publisher))
    code, payload = _run([str(folder / WHEEL), "--require", "attestation"], capsys)
    assert code == 1, payload
    assert _statuses(payload, "attestation") == {WHEEL: "mismatch"}


@pytest.mark.parametrize("cert", [
    {"ref": "refs/heads/dev"}, {"ref": None}, {"issuer": None}, {"issuer": "https://accounts.google.com"},
    {"workflow": None}, {"workflow": "release.yml"}, {"config_ref": "refs/heads/main"}, {"repository": None},
    {"environment": None}, {"environment": "staging"},
], ids=["branch-ref", "no-ref", "no-issuer", "google-issuer", "no-config", "other-workflow", "config-ref", "no-repo",
        "no-environment", "other-environment"])
def test_a_certificate_other_than_the_trusted_publisher_is_a_mismatch(tmp_path, capsys, monkeypatch, fake_policy,
                                                                       cert) -> None:
    calls: list = []
    monkeypatch.setitem(sys.modules, "pypi_attestations", _fake_pypi_attestations(calls))
    folder = _release(tmp_path)
    _write_provenance(folder, WHEEL, _provenance(WHEEL, _sha((folder / WHEEL).read_bytes()), **cert))
    code, payload = _run([str(folder / WHEEL)], capsys)
    assert code == 1, payload
    assert _statuses(payload, "attestation") == {WHEEL: "mismatch"}


def test_bare_attestation_gets_the_full_check_against_the_trusted_publisher(tmp_path, capsys, monkeypatch,
                                                                            fake_policy) -> None:
    calls: list = []
    monkeypatch.setitem(sys.modules, "pypi_attestations", _fake_pypi_attestations(calls))
    folder = _release(tmp_path)
    digest = _sha((folder / WHEEL).read_bytes())
    (folder / f"{WHEEL}.publish.attestation").write_text(json.dumps(_attestation(WHEEL, digest)))
    code, payload = _run([str(folder / WHEEL)], capsys)
    assert _statuses(payload, "attestation") == {WHEEL: "verified"}, payload
    assert calls[0][0] == ("policy", "magrathean-uk/auditex", VERSION)


@pytest.mark.parametrize("environment", [None, "staging"])
def test_a_bare_attestation_from_another_environment_is_a_mismatch(tmp_path, capsys, no_pypi_attestations,
                                                                   environment) -> None:
    # A bare attestation has no publisher object, so only the certificate can say which environment signed it.
    folder = _release(tmp_path)
    digest = _sha((folder / WHEEL).read_bytes())
    (folder / f"{WHEEL}.publish.attestation").write_text(
        json.dumps(_attestation(WHEEL, digest, environment=environment)))
    code, payload = _run([str(folder / WHEEL)], capsys)
    assert code == 1, payload
    assert _statuses(payload, "attestation") == {WHEEL: "mismatch"}


# --- the real pypi-attestations package (tests/requirements-verify.txt) -----------------------------------------------

# Sigstore signs with short-lived certificates and a public log, so a genuine provenance cannot be constructed. This is
# PyPI's for a public release of requests, which its publish.yml also uploads from a version tag.
_REQUESTS = "requests-2.34.2-py3-none-any.whl"
_REQUESTS_SHA256 = "2a0d60c172f83ac6ab31e4554906c0f3b3588d37b5cb939b1c061f4907e278e0"


@pytest.fixture
def real_sigstore(tmp_path, monkeypatch):
    pytest.importorskip("pypi_attestations", reason="pip install -r tests/requirements-verify.txt")
    for name in ("HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME"):
        monkeypatch.setenv(name, str(tmp_path))
    monkeypatch.setattr(release_verify, "TRUSTED_ENVIRONMENT", "publish")


def _check_genuine(**changes) -> dict:
    doc = json.loads(lzma.decompress((GENUINE / f"{_REQUESTS}.provenance.xz").read_bytes()))
    args = {"filename": _REQUESTS, "digest": _REQUESTS_SHA256, "version": "2.34.2", "expected_repo": "psf/requests",
            **changes}
    return release_verify.check_provenance_doc(doc, args["filename"], args["digest"], args["version"],
                                               expected_repo=args["expected_repo"], offline=True, source="saved")


def test_a_genuine_provenance_verifies_offline_with_the_real_library(real_sigstore) -> None:
    row = _check_genuine()
    assert (row["status"], row["detail"]) == ("verified", "Sigstore verification passed (pypi-attestations)")


def test_the_full_check_itself_refuses_another_tag_repository_or_digest(real_sigstore) -> None:
    doc = json.loads(lzma.decompress((GENUINE / f"{_REQUESTS}.provenance.xz").read_bytes()))
    attestations = doc["attestation_bundles"][0]["attestations"]
    genuine = (_REQUESTS, _REQUESTS_SHA256, "2.34.2", "psf/requests")
    assert release_verify._full_check(attestations, *genuine, True)[0] == "verified"
    for index, value in ((1, "0" * 64), (2, "2.34.1"), (3, "magrathean-uk/auditex")):
        changed = [*genuine[:index], value, *genuine[index + 1:]]
        status, detail = release_verify._full_check(attestations, *changed, True)
        assert status == "mismatch" and "Sigstore verification failed" in detail, (value, detail)


@pytest.mark.parametrize(("changes", "detail"), [
    ({"version": "2.34.1"}, "published from refs/tags/v2.34.2, not refs/tags/v2.34.1"),
    ({"expected_repo": "magrathean-uk/auditex"}, "publisher is psf/requests, not magrathean-uk/auditex"),
], ids=["version", "repository"])
def test_a_genuine_provenance_of_another_release_is_a_mismatch(real_sigstore, changes, detail) -> None:
    row = _check_genuine(**changes)
    assert (row["status"], row["detail"]) == ("mismatch", detail)


def test_the_environment_is_read_from_a_genuine_certificate(monkeypatch) -> None:
    doc = json.loads(lzma.decompress((GENUINE / f"{_REQUESTS}.provenance.xz").read_bytes()))
    (attestation,) = doc["attestation_bundles"][0]["attestations"]
    args = (attestation, _REQUESTS, _REQUESTS_SHA256, "2.34.2", "psf/requests")
    status, detail, _ = release_verify._inspect_attestation(*args)
    assert (status, detail) == ("mismatch", "signed from environment publish, not pypi")
    monkeypatch.setattr(release_verify, "TRUSTED_ENVIRONMENT", "publish")
    assert release_verify._inspect_attestation(*args)[0] == "partial"


def test_the_manual_names_the_tested_library_range() -> None:
    root = Path(__file__).resolve().parents[1]
    (requirement,) = [line for line in (root / "tests/requirements-verify.txt").read_text().splitlines()
                      if line and not line.startswith("#")]
    assert f"'{requirement}'" in (root / "docs/reference/verify-command.md").read_text(encoding="utf-8")


def test_fetch_provenance_ignores_a_local_provenance_file(tmp_path, capsys, monkeypatch, fake_policy) -> None:
    # A planted file next to the download must not stand in for PyPI's copy when --fetch-provenance is asked for.
    import requests

    calls: list = []
    monkeypatch.setitem(sys.modules, "pypi_attestations", _fake_pypi_attestations(calls))
    folder = _release(tmp_path)
    _write_provenance(folder, WHEEL, _provenance(WHEEL, _sha((folder / WHEEL).read_bytes())))
    seen: list = []

    def fake_get(url, **kwargs):
        seen.append(url)
        return _Response(404)

    monkeypatch.setattr(requests, "get", fake_get)
    code, payload = _run([str(folder / WHEEL), "--fetch-provenance", "--require", "attestation"], capsys)
    assert code == 2, payload
    (row,) = [row for row in payload["checks"] if row["check"] == "attestation"]
    assert row["status"] == "not_checked" and "PyPI" in row["detail"]
    assert seen and not calls


def test_provenance_and_fetch_provenance_together_are_refused(tmp_path, capsys) -> None:
    folder = _release(tmp_path)
    other = tmp_path / "saved.json"
    other.write_text("{}")
    with pytest.raises(SystemExit) as exc:
        product_cli.main(["verify", str(folder / WHEEL), "--provenance", str(other), "--fetch-provenance"])
    assert exc.value.code == 2
    assert "--fetch-provenance" in capsys.readouterr().err


def test_no_network_without_the_flag(tmp_path, capsys, monkeypatch, no_pypi_attestations) -> None:
    import requests

    def refuse(*args, **kwargs):
        raise AssertionError("network used without --fetch-provenance")

    monkeypatch.setattr(requests, "get", refuse)
    folder = _release(tmp_path)
    code, payload = _run([str(folder)], capsys)
    assert code == 2
    assert "--fetch-provenance" in " ".join(row["detail"] for row in payload["checks"] if row["check"] == "attestation")


class _Response:
    def __init__(self, status: int, body: bytes = b""):
        self.status_code, self._body = status, body

    def iter_content(self, chunk_size):
        for start in range(0, len(self._body), chunk_size):
            yield self._body[start:start + chunk_size]

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_fetch_provenance_from_pypi(tmp_path, capsys, monkeypatch, no_pypi_attestations) -> None:
    import requests

    folder = _release(tmp_path)
    digest = _sha((folder / WHEEL).read_bytes())
    seen: list = []

    def fake_get(url, *, headers, timeout, stream, allow_redirects, auth):
        seen.append((url, headers["Accept"], allow_redirects))
        if url.endswith(f"/{WHEEL}/provenance"):
            return _Response(200, json.dumps(_provenance(WHEEL, digest)).encode())
        return _Response(404)

    monkeypatch.setattr(requests, "get", fake_get)
    code, payload = _run([str(folder), "--fetch-provenance"], capsys)
    assert code == 2, payload
    assert _statuses(payload, "attestation") == {WHEEL: "partial", SDIST: "not_checked"}
    assert (f"https://pypi.org/integrity/auditex/{VERSION}/{WHEEL}/provenance",
            "application/vnd.pypi.integrity.v1+json", False) in seen


@pytest.mark.parametrize("response", [_Response(500), _Response(200, b"not json"), "raise"])
def test_fetch_failures_are_not_checked(tmp_path, capsys, monkeypatch, no_pypi_attestations, response) -> None:
    import requests

    def fake_get(url, **kwargs):
        if response == "raise":
            raise requests.ConnectionError("constructed")
        return response

    monkeypatch.setattr(requests, "get", fake_get)
    folder = _release(tmp_path)
    code, payload = _run([str(folder / WHEEL), "--fetch-provenance"], capsys)
    assert code == 2
    assert _statuses(payload, "attestation") == {WHEEL: "not_checked"}


@pytest.mark.parametrize("extra_bytes", [b"", b" "], ids=["exact-limit", "one-byte-over"])
def test_fetched_provenance_size_limit_counts_bytes_before_parsing(tmp_path, capsys, monkeypatch, fake_policy, extra_bytes) -> None:
    import requests

    folder = _release(tmp_path)
    digest = _sha((folder / WHEEL).read_bytes())
    body = json.dumps(_provenance(WHEEL, digest)).encode("utf-8")
    calls = []
    monkeypatch.setattr(release_verify, "_JSON_LIMIT", len(body))
    monkeypatch.setattr(requests, "get", lambda *args, **kwargs: _Response(200, body + extra_bytes))
    monkeypatch.setitem(sys.modules, "pypi_attestations", _fake_pypi_attestations(calls))

    code, payload = _run([str(folder / WHEEL), "--fetch-provenance", "--require", "attestation"], capsys)

    [row] = [row for row in payload["checks"] if row["check"] == "attestation"]
    if extra_bytes:
        assert (code, row["status"], row["detail"]) == (2, "not_checked", "PyPI provenance is too large")
        assert calls == []
    else:
        assert (code, row["status"]) == (0, "verified")
        assert calls == [(("policy", "magrathean-uk/auditex", VERSION), WHEEL, digest, False)]


# --- parser rules -------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("extra", [["--js"], ["--fetch"], ["--allowed", "x"], ["--req", "tag"],
                                   ["--prov", "x"], ["--expect-repo", "x"]], ids=lambda extra: extra[0])
def test_verify_rejects_abbreviated_flags(tmp_path, capsys, extra) -> None:
    # Each abbreviation is complete syntax for its full flag, so only allow_abbrev=False makes it fail.
    parser = product_cli._build_verify_parser()
    assert parser.allow_abbrev is False
    with pytest.raises(SystemExit) as exc:
        product_cli.main(["verify", str(tmp_path), *extra])
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert "unrecognized arguments" in err or "error: invalid arguments" in err


def test_verify_flags_carry_no_secrets_and_never_echo_one(tmp_path, capsys) -> None:
    parser = product_cli._build_verify_parser()
    assert parser.allow_abbrev is False
    flags = {option for action in parser._actions for option in action.option_strings}
    assert not flags & SENSITIVE_ARG_FLAGS
    folder = _release(tmp_path)
    canary = "constructed-canary-verify-zz9"
    with pytest.raises(SystemExit):
        product_cli.main(["verify", str(folder), "--token", canary])
    captured = capsys.readouterr()
    assert canary not in captured.err + captured.out


# --- calendar versions --------------------------------------------------------------------------------------------

CALENDAR = "2026.12.0"


def test_release_tags_are_bare_calendar_versions_and_v_prefixed_before() -> None:
    assert release_verify.release_tag("2026.12.0") == "2026.12.0"
    assert release_verify.release_tag("2027.1.13") == "2027.1.13"
    assert release_verify.release_tag("2.7.1") == "v2.7.1"
    # Not calendar versions: a leading zero, a thirteenth month, a short year.
    for version in ("2026.01.0", "2026.13.0", "2026.12.01", "26.12.0"):
        assert release_verify.release_tag(version) == f"v{version}", version


def _calendar_release(tmp_path: Path) -> Path:
    folder = tmp_path / "cal"
    folder.mkdir()
    for name in (f"auditex-{CALENDAR}-py3-none-any.whl", f"auditex-{CALENDAR}.tar.gz"):
        (folder / name).write_bytes(f"constructed {name}".encode())
    return folder


def test_calendar_release_verifies_against_its_bare_tag(tmp_path, capsys, signed_repo) -> None:
    folder = _calendar_release(tmp_path)
    signed_repo.tag(CALENDAR, message=_tag_message(folder))
    code, payload = _run([str(folder), "--repo", str(signed_repo.repo), "--allowed-signers",
                          str(signed_repo.allowed), "--require", "tag"], capsys)
    assert code == 0, payload
    assert _statuses(payload, "tag") == {CALENDAR: "verified"}
    assert payload["authenticated"] == sorted(path.name for path in folder.iterdir())


def test_calendar_release_ignores_a_v_prefixed_tag(tmp_path, capsys, signed_repo) -> None:
    folder = _calendar_release(tmp_path)
    signed_repo.tag(f"v{CALENDAR}", message=_tag_message(folder))
    code, payload = _run([str(folder), "--repo", str(signed_repo.repo), "--allowed-signers",
                          str(signed_repo.allowed)], capsys)
    assert code == 2, payload
    assert _statuses(payload, "tag") == {CALENDAR: "not_checked"}


def test_calendar_release_provenance_names_the_bare_tag_ref(tmp_path, capsys, no_pypi_attestations) -> None:
    folder = _calendar_release(tmp_path)
    wheel = f"auditex-{CALENDAR}-py3-none-any.whl"
    digest = _sha((folder / wheel).read_bytes())
    _write_provenance(folder, wheel, _provenance(wheel, digest, ref=f"refs/tags/{CALENDAR}"))
    code, payload = _run([str(folder / wheel)], capsys)
    assert _statuses(payload, "attestation") == {wheel: "partial"}, payload
    _write_provenance(folder, wheel, _provenance(wheel, digest, ref=f"refs/tags/v{CALENDAR}"))
    code, payload = _run([str(folder / wheel)], capsys)
    assert code == 1 and _statuses(payload, "attestation") == {wheel: "mismatch"}


# #228: a single long subject does not pad every row, and rows fit the terminal.

def _text_payload(subjects: list[str], detail: str = "ok") -> dict:
    return {
        "status": "verified", "exit_code": 0, "files": len(subjects), "authenticated": len(subjects), "required": [],
        "checks": [{"check": "sha256", "subject": subject, "status": "verified", "detail": detail} for subject in subjects],
    }


def test_render_text_does_not_pad_every_row_to_the_longest_subject() -> None:
    from auditex.release_verify import render_text

    long_name = "auditex-2026.12.0-py3-none-any-with-a-very-long-release-asset-name.whl.sigstore.json"
    text = render_text(_text_payload(["a.whl", long_name, "b.tar.gz"]), width=80)
    lines = text.splitlines()

    assert lines[0] == "auditex verify: VERIFIED (exit 0)"
    assert long_name in text and all(len(line) <= 80 for line in lines if long_name not in line)
    short = next(line for line in lines if "b.tar.gz" in line)
    assert len(short) < 60 and "verified" in short


@pytest.mark.parametrize("width", [60, 80, 120])
def test_render_text_wraps_a_long_detail_and_keeps_the_status_word(width: int) -> None:
    from auditex.release_verify import render_text

    detail = "the recorded digest and the computed digest agree for this file " * 4
    text = render_text(_text_payload(["a.whl", "b.whl"], detail), width=width)

    assert all(len(line) <= width for line in text.splitlines())
    assert text.count("verified") >= 2 and "auditex verify: VERIFIED (exit 0)" in text
