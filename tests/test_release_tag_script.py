"""M20 H2: the release tag carries the SHA-256 list of the release files, and auditex verify accepts exactly that.

Every value is constructed: a throwaway repository, throwaway SSH keys and fake release files.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from auditex import cli as product_cli
from auditex import release_verify

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("release_tag", ROOT / "scripts" / "release-tag.py")
release_tag = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release_tag)

VERSION = "9.8.7"


def _dist(folder: Path, commit: str, *, version: str = VERSION) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    wheel, sdist = f"auditex-{version}-py3-none-any.whl", f"auditex-{version}.tar.gz"
    (folder / wheel).write_bytes(b"constructed wheel")
    (folder / sdist).write_bytes(b"constructed sdist")
    for name in (wheel, sdist):
        digest = hashlib.sha256((folder / name).read_bytes()).hexdigest()
        doc = {"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {
            "component": {"type": "library", "name": "auditex", "version": version,
                          "hashes": [{"alg": "SHA-256", "content": digest}],
                          # Where scripts/generate-release-sbom.py writes it: on the component, not on metadata.
                          "properties": [{"name": "auditex:git-commit", "value": commit}]}}}
        (folder / f"{name}.cdx.json").write_text(json.dumps(doc), encoding="utf-8")
    names = sorted(path.name for path in folder.iterdir())
    (folder / "SHA256SUMS").write_text(
        "".join(f"{hashlib.sha256((folder / n).read_bytes()).hexdigest()}  {n}\n" for n in names), encoding="ascii")
    return folder


def test_message_round_trips_through_the_verify_parser(tmp_path) -> None:
    text = (_dist(tmp_path / "dist", "c" * 40) / "SHA256SUMS").read_text()
    message = release_verify.release_tag_message(VERSION, text)
    assert message.startswith(f"Auditex {VERSION}\n") and message.endswith("\n")
    assert release_verify.tag_file_list(message) == release_verify.parse_sums(text)
    assert release_verify.tag_file_list("Auditex 2.6.0\n") is None
    with pytest.raises(release_verify._Unreadable):
        release_verify.tag_file_list(f"{release_verify.TAG_SUMS_BEGIN}\n{'a' * 64}  x\n")


@pytest.mark.parametrize("damage", ["extra", "missing", "digest", "commit"])
def test_read_dist_refuses_an_incomplete_or_stale_folder(tmp_path, monkeypatch, damage) -> None:
    folder = _dist(tmp_path / "dist", "c" * 40)
    if damage == "extra":
        (folder / "SHA256SUMS").write_text((folder / "SHA256SUMS").read_text() + f"{'a' * 64}  extra.txt\n")
    elif damage == "missing":
        (folder / f"auditex-{VERSION}.tar.gz").unlink()
    elif damage == "digest":
        (folder / f"auditex-{VERSION}-py3-none-any.whl").write_bytes(b"changed")
    with pytest.raises(release_tag.ReleaseTagError):
        release_tag.read_dist(folder, VERSION, "d" * 40 if damage == "commit" else "c" * 40)


@pytest.fixture
def lab(tmp_path, monkeypatch):
    if not shutil.which("git") or not shutil.which("ssh-keygen"):
        pytest.skip("git and ssh-keygen are needed")
    keys = tmp_path / "keys"
    keys.mkdir()
    for name in ("release", "other"):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", str(keys / name)], check=True,
                       stdin=subprocess.DEVNULL)
    config = tmp_path / "gitconfig"
    config.write_text(f"[user]\n\tname = Constructed\n\temail = c@example.invalid\n\tsigningkey = {keys / 'release.pub'}\n"
                      "[gpg]\n\tformat = ssh\n[gpg \"ssh\"]\n\tprogram = ssh-keygen\n[tag]\n\tgpgSign = false\n"
                      "[commit]\n\tgpgSign = false\n")
    for key in [key for key in os.environ if key.startswith("GIT_")]:
        monkeypatch.delenv(key)
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(config))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.setenv("HOME", str(tmp_path))
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
    (repo / ".gitignore").write_text("dist/\n")
    subprocess.run(["git", "-C", str(repo), "add", ".gitignore"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "constructed"], check=True)
    head = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True,
                          text=True).stdout.strip()
    allowed = tmp_path / "allowed_signers"
    allowed.write_text(f'release namespaces="git" {(keys / "release.pub").read_text()}')
    monkeypatch.setattr(release_tag, "ROOT", repo)
    monkeypatch.setattr(release_tag, "project_version", lambda: VERSION)
    return repo, _dist(repo / "dist", head), allowed


def test_create_signs_the_list_into_the_tag_and_verify_accepts_the_files(lab, tmp_path, capsys) -> None:
    repo, dist, allowed = lab
    assert release_tag.create(dist, allowed) == f"v{VERSION}"
    assert "the build matches the 4 files" in release_tag.check(f"v{VERSION}", dist, allowed)
    # A PyPI-style download: the wheel and sdist only, no SHA256SUMS, checked against the tag in the checkout.
    download = tmp_path / "download"
    download.mkdir()
    for name in (f"auditex-{VERSION}-py3-none-any.whl", f"auditex-{VERSION}.tar.gz"):
        shutil.copy(dist / name, download / name)
    code = product_cli.main(["verify", str(download), "--repo", str(repo), "--allowed-signers", str(allowed),
                             "--require", "tag", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert code == 0, payload
    assert payload["authenticated"] == sorted(path.name for path in download.iterdir())


def test_check_refuses_a_build_that_differs_from_the_signed_list(lab) -> None:
    repo, dist, allowed = lab
    release_tag.create(dist, allowed)
    (dist / f"auditex-{VERSION}.tar.gz").write_bytes(b"rebuilt differently")
    names = sorted(path.name for path in dist.iterdir() if path.name != "SHA256SUMS")
    (dist / "SHA256SUMS").write_text(
        "".join(f"{hashlib.sha256((dist / n).read_bytes()).hexdigest()}  {n}\n" for n in names))
    with pytest.raises(release_tag.ReleaseTagError, match="differ from the SHA-256 list"):
        release_tag.check(f"v{VERSION}", dist, allowed)


def test_create_refuses_a_dirty_tree_and_an_existing_tag(lab) -> None:
    repo, dist, allowed = lab
    (repo / "stray.txt").write_text("x")
    with pytest.raises(release_tag.ReleaseTagError, match="uncommitted"):
        release_tag.create(dist)
    (repo / "stray.txt").unlink()
    release_tag.create(dist, allowed)
    with pytest.raises(release_tag.ReleaseTagError, match="already exists"):
        release_tag.create(dist)


@pytest.mark.parametrize("trusted", ["other-key", "built-in-key"])
def test_create_deletes_a_tag_the_release_key_did_not_sign(lab, tmp_path, capsys, trusted) -> None:
    repo, dist, _ = lab
    argv = ["create", "--dist", str(dist)]
    if trusted == "other-key":
        signers = tmp_path / "other_signers"
        signers.write_text(f'release namespaces="git" {(tmp_path / "keys" / "other.pub").read_text()}')
        argv += ["--allowed-signers", str(signers)]
    assert release_tag.main(argv) == 1
    captured = capsys.readouterr()
    assert "git push" not in captured.out and "do not push it: signed by key SHA256:" in captured.err
    assert subprocess.run(["git", "-C", str(repo), "tag"], check=True, capture_output=True, text=True).stdout == ""


def test_a_calendar_version_is_tagged_without_v(lab, monkeypatch) -> None:
    repo, _, allowed = lab
    calendar = "2026.12.0"
    monkeypatch.setattr(release_tag, "project_version", lambda: calendar)
    (repo / ".gitignore").write_text("dist/\ndist-calendar/\n")
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-am", "ignore"], check=True)
    head = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True,
                          text=True).stdout.strip()
    dist = _dist(repo / "dist-calendar", head, version=calendar)
    assert release_tag.create(dist, allowed) == calendar
    assert "the build matches the 4 files" in release_tag.check(calendar, dist, allowed)
    with pytest.raises(release_tag.ReleaseTagError, match="is not the release tag 2026.12.0"):
        release_tag.check(f"v{calendar}", dist, allowed)


@pytest.mark.parametrize("argv", [["check", "v1.2.3", "--allowed", "x"], ["create", "--di", "x"], ["message", "--dist"],
                                  ["create", "--dist", "a", "--dist", "b"], ["message", "--allowed-signers", "x"],
                                  ["check"], ["tag"], []])
def test_arguments_are_exact(capsys, argv) -> None:
    assert release_tag.main(argv) == 2
    assert "usage: release-tag.py" in capsys.readouterr().err
