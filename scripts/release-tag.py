#!/usr/bin/env python3
"""Create, or check, the signed release tag that carries the release files' SHA-256 list.

    release-tag.py message [--dist DIR]     print the tag message for the files in DIR (default dist)
    release-tag.py create [--dist DIR]      create the signed, annotated release tag at HEAD with that message
    release-tag.py check TAG [--dist DIR]   the tag is signed by the release key and lists exactly DIR's SHA256SUMS

The release tag is the calendar version itself, YYYY.M.N (2026.12.0 onwards, no "v" prefix); the releases before it
were tagged vX.Y.Z and keep those tags. `make release-tag` runs `make dist` and then `create`. The tag message holds
the SHA256SUMS lines of the wheel, the sdist and both SBOMs between two marker lines, so the tag signature vouches
for the file bytes: `auditex verify` checks downloads against that list. Before tagging, `create` checks that the dist folder holds exactly the four
release files for the pyproject.toml version, that SHA256SUMS matches them, that both SBOMs name HEAD as their commit
and that the working tree is clean. It signs with the operator's own git signing setup, then checks the new tag as
`auditex verify` will and deletes it when the release key did not sign it. It pushes nothing. `create` and `check`
take --allowed-signers FILE to trust another key than the built-in release key (a fork).

The message format and the tag check come from src/auditex/release_verify.py, loaded by path so this runs with only
the standard library (the publish workflow's builder has no Auditex dependencies installed). The arguments are read
by hand, exactly as written, so no flag can be abbreviated.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _load(name: str, relative: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


rv = _load("auditex_release_verify", "src/auditex/release_verify.py")



class ReleaseTagError(RuntimeError):
    pass


def _git(*args: str, check: bool = True) -> str:
    result = subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, text=True, stdin=subprocess.DEVNULL)
    if check and result.returncode != 0:
        raise ReleaseTagError(f"git {' '.join(args)} failed: {result.stderr.strip() or result.stdout.strip()}")
    return result.stdout


def project_version() -> str:
    return tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]


def release_names(version: str) -> list[str]:
    wheel, sdist = f"auditex-{version}-py3-none-any.whl", f"auditex-{version}.tar.gz"
    return sorted([wheel, sdist, f"{wheel}.cdx.json", f"{sdist}.cdx.json"])


def read_dist(dist: Path, version: str, head: str | None = None) -> str:
    """The SHA256SUMS text of a complete, self-consistent release folder for `version` (built from `head`)."""
    sums_path = dist / rv.SUMS_NAME
    if not sums_path.is_file():
        raise ReleaseTagError(f"{dist.name}/{rv.SUMS_NAME} is missing; run make dist")
    text = sums_path.read_text(encoding="ascii")
    listed = rv.parse_sums(text)
    expected = release_names(version)
    if sorted(listed) != expected:
        raise ReleaseTagError(f"{rv.SUMS_NAME} lists {', '.join(sorted(listed))}, not the {version} release files "
                              f"{', '.join(expected)}")
    for name, digest in listed.items():
        path = dist / name
        if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise ReleaseTagError(f"{name} is missing or does not match {rv.SUMS_NAME}; run make dist again")
    if head is not None:
        for name in expected:
            if name.endswith(".cdx.json"):
                properties = json.loads((dist / name).read_text(encoding="utf-8"))["metadata"]["component"].get("properties", [])
                commits = {item.get("value") for item in properties if item.get("name") == "auditex:git-commit"}
                if commits != {head}:
                    raise ReleaseTagError(f"{name} was built from {', '.join(sorted(map(str, commits))) or 'no commit'}"
                                          f", not HEAD {head}; run make dist again")
    return text


def create(dist: Path, allowed_signers: Path | None = None) -> str:
    version = project_version()
    tag = rv.release_tag(version)
    if _git("status", "--porcelain").strip():
        raise ReleaseTagError("the working tree has uncommitted changes; commit them, then make release-tag")
    if _git("rev-parse", "--verify", "--quiet", f"refs/tags/{tag}", check=False).strip():
        raise ReleaseTagError(f"tag {tag} already exists")
    head = _git("rev-parse", "HEAD").strip()
    sums_text = read_dist(dist, version, head)
    message = rv.release_tag_message(version, sums_text)
    with tempfile.TemporaryDirectory(prefix="auditex-release-tag-") as scratch:
        message_file = Path(scratch) / "message"
        message_file.write_text(message, encoding="utf-8")
        _git("tag", "--sign", "--annotate", "--cleanup=strip", "--file", str(message_file), tag, head)
    row, listed = rv.check_tag(version, repo=ROOT, allowed_signers=allowed_signers)
    if row["status"] != rv.VERIFIED or listed != rv.parse_sums(sums_text):
        _git("tag", "--delete", tag)
        problem = row["detail"] if row["status"] != rv.VERIFIED else "the tag does not carry the file list"
        raise ReleaseTagError(f"{tag} was deleted, do not push it: {problem}. Check git's SSH signing setup "
                              "(gpg.format ssh, user.signingkey set to the release key)")
    return tag


def check(tag: str, dist: Path, allowed_signers: Path | None = None) -> str:
    version = project_version()
    if tag != rv.release_tag(version):
        raise ReleaseTagError(f"{tag} is not the release tag {rv.release_tag(version)} of the pyproject.toml version "
                              f"{version}")
    sums_text = read_dist(dist, version)
    row, listed = rv.check_tag(version, repo=ROOT, allowed_signers=allowed_signers)
    if row["status"] != rv.VERIFIED:
        raise ReleaseTagError(f"{tag}: {row['detail']}")
    if listed is None:
        raise ReleaseTagError(f"{tag} carries no SHA256SUMS list; tag releases with make release-tag")
    if listed != rv.parse_sums(sums_text):
        raise ReleaseTagError(f"the files built from {tag} differ from the SHA-256 list signed into it")
    return f"{tag}: {row['detail']}; the build matches the {len(listed)} files the tag lists"


USAGE = ("usage: release-tag.py message [--dist DIR] | create [--dist DIR] [--allowed-signers FILE] | "
         "check TAG [--dist DIR] [--allowed-signers FILE]")


def parse_args(argv: list[str]) -> dict:
    """Exact flags only: no abbreviations, no flag given twice, no stray arguments."""
    if not argv or argv[0] not in ("message", "create", "check"):
        raise ReleaseTagError(USAGE)
    command, rest = argv[0], argv[1:]
    args: dict = {"command": command, "dist": ROOT / "dist", "allowed_signers": None, "tag": None}
    if command == "check":
        if not rest or rest[0].startswith("-"):
            raise ReleaseTagError(USAGE)
        args["tag"], rest = rest[0], rest[1:]
    flags = {"--dist": "dist"} | ({"--allowed-signers": "allowed_signers"} if command != "message" else {})
    seen = set()
    while rest:
        flag = rest[0]
        if flag not in flags or flag in seen or len(rest) < 2:
            raise ReleaseTagError(USAGE)
        seen.add(flag)
        args[flags[flag]], rest = Path(rest[1]), rest[2:]
    return args


def main(argv: list[str]) -> int:
    try:
        args = parse_args(argv)
        if args["command"] == "message":
            version = project_version()
            sys.stdout.write(rv.release_tag_message(version, read_dist(args["dist"], version)))
        elif args["command"] == "create":
            tag = create(args["dist"], args["allowed_signers"])
            print(f"created signed tag {tag} with the release SHA-256 list; push it with: git push origin {tag}")
        else:
            print(check(args["tag"], args["dist"], args["allowed_signers"]))
    except (ReleaseTagError, rv._Unreadable, OSError, ValueError, KeyError) as exc:
        print(f"release-tag.py: {exc}", file=sys.stderr)
        return 1 if not str(exc).startswith("usage:") else 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
