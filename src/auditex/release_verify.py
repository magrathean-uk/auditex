"""Verify downloaded Auditex release files: ``auditex verify <wheel|sdist|folder>``.

Checks, each reported on its own:

* ``tag``: inside a git checkout of Auditex, the annotated release tag (``YYYY.M.N`` from 2026.12.0, ``vX.Y.Z``
  before) through ``git verify-tag``, trusting only the Auditex release signing key (or an allowed-signers file the operator names),
  the signer it reports, and the SHA256SUMS list the release step writes into the signed tag message: every file must
  be listed there with its SHA-256.
* ``attestation``: PEP 740 provenance for each file, read from ``<file>.provenance``, ``<file>.provenance.json`` or
  ``<file>.publish.attestation`` next to it, from ``--provenance``, or only from PyPI's integrity API when the operator
  passes ``--fetch-provenance``. The signing certificate must name this project's Trusted Publisher (GitHub Actions,
  ``publish.yml``, environment ``pypi``, ref ``refs/tags/<release tag>``). The full Sigstore check needs the optional
  ``pypi-attestations`` package; without it the identity, file name, digest and DSSE signature are checked and the
  result is ``partial``.
* ``sha256``: every wheel and sdist against the signed tag's list when there is one, else against a ``SHA256SUMS``
  file (given, or next to the files). A match with an unsigned ``SHA256SUMS`` is only ``partial``.
* ``sbom``: a CycloneDX JSON SBOM next to the files, by its hash (signed list or ``SHA256SUMS``), the name and version
  it describes and the artefact digest it names. Each wheel and sdist has an SBOM of its own.

Exit 0 needs every file vouched for by a source the operator did not download beside it: the signed tag's list or a
verified attestation. Matching an unsigned ``SHA256SUMS`` alone is "consistent, not authenticated" (exit 2).

Read-only: nothing in the release folder or the checkout is written; the tag check writes the pinned allowed-signers
line to a private temporary folder that is removed afterwards. Offline unless ``--fetch-provenance`` is given.

Exit codes: 0 verified, 1 a check contradicts the files (mismatch), 2 could not check (no trusted source vouches for
every file, or a ``--require``d check did not verify).
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import textwrap
import tomllib
import urllib.parse
from collections.abc import Iterable
from pathlib import Path, PurePosixPath
from typing import Any

PROJECT = "auditex"
DEFAULT_REPOSITORY = "magrathean-uk/auditex"
SUMS_NAME = "SHA256SUMS"
PYPI_INTEGRITY_URL = "https://pypi.org/integrity/{project}/{version}/{filename}/provenance"
PYPI_INTEGRITY_ACCEPT = "application/vnd.pypi.integrity.v1+json"

# The key that signs Auditex release tags (public key only; the same key is embedded in every signed tag). The tag
# check trusts this key and nothing from the operator's own git configuration unless --allowed-signers names a file.
RELEASE_SIGNERS = (
    ("auditex-release", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJgtx9tAmjhVnb+7zHA/e7xVuNRTxEc6DBK0y8yFBp38"),
)

VERIFIED = "verified"
PARTIAL = "partial"
MISMATCH = "mismatch"
NOT_CHECKED = "not_checked"
EXIT_VERIFIED, EXIT_MISMATCH, EXIT_NOT_CHECKED = 0, 1, 2
REQUIRABLE = ("tag", "sbom", "attestation")

_VERSION = r"(?P<version>[0-9][0-9A-Za-z.+!]*)"
_WHEEL_RE = re.compile(rf"^{PROJECT}-{_VERSION}(?:-[0-9][^-]*)?-[^-]+-[^-]+-[^-]+\.whl$")
_SDIST_RE = re.compile(rf"^{PROJECT}-{_VERSION}\.tar\.gz$")
_SUMS_GNU = re.compile(r"^(?P<digest>[0-9A-Fa-f]{64}) [ *](?P<name>\S.*)$")
_SUMS_BSD = re.compile(r"^SHA256 \((?P<name>.+)\) = (?P<digest>[0-9A-Fa-f]{64})$")
# Calendar versions, YYYY.M.N: no leading zero on the month or the release number, no "v" prefix.
_CALENDAR_RE = re.compile(r"[0-9]{4}\.(?:[1-9]|1[0-2])\.(?:0|[1-9][0-9]*)")
_SBOM_SUFFIXES = (".cdx.json", ".cyclonedx.json")
# The release tag message carries the SHA256SUMS lines of the release files between these two lines, so the tag
# signature vouches for the file bytes (scripts/release-tag.py writes it).
TAG_SUMS_BEGIN = "-----BEGIN AUDITEX SHA256SUMS-----"
TAG_SUMS_END = "-----END AUDITEX SHA256SUMS-----"
_PROVENANCE_SUFFIXES = (".provenance", ".provenance.json", ".publish.attestation")
_SUMS_LIMIT = 1024 * 1024
_JSON_LIMIT = 16 * 1024 * 1024
_FETCH_TIMEOUT = 30
_GIT_TIMEOUT = 60
_CHUNK = 1024 * 1024
# What json.loads raises on a file made to break it: bad text or syntax, an over-long number, too deep a nesting.
_JSON_ERRORS = (ValueError, RecursionError)

# This project's PyPI Trusted Publisher: the only signing identity an attestation may carry. The repository can be
# changed with --expect-repository (a fork); the workflow, the environment and the tag ref cannot.
TRUSTED_WORKFLOW = "publish.yml"
TRUSTED_ENVIRONMENT = "pypi"
GITHUB_ACTIONS_ISSUER = "https://token.actions.githubusercontent.com"

# Fulcio certificate extensions (Sigstore OID registry), DER-string forms: the OIDC issuer, the source repository and
# ref, the build config URI (the top-level workflow file at a ref) and the job's deployment environment.
_OID_ISSUER_V2 = "1.3.6.1.4.1.57264.1.8"
_OID_SOURCE_REPOSITORY_URI = "1.3.6.1.4.1.57264.1.12"
_OID_SOURCE_REPOSITORY_REF = "1.3.6.1.4.1.57264.1.14"
_OID_BUILD_CONFIG_URI = "1.3.6.1.4.1.57264.1.18"
_OID_DEPLOYMENT_ENVIRONMENT = "1.3.6.1.4.1.57264.1.23"
_DSSE_PAYLOAD_TYPE = b"application/vnd.in-toto+json"
_FULL_CHECK_HINT = "certificate chain and transparency log not checked: install pypi-attestations for the full Sigstore check"


class _Unreadable(ValueError):
    """Evidence that exists but cannot be read or parsed: the check it feeds is "not checked"."""


def _check(check: str, subject: str, status: str, detail: str, **extra: Any) -> dict[str, Any]:
    return {"check": check, "subject": subject, "status": status, "detail": detail, **extra}


def release_tag(version: str) -> str:
    """The git tag of a release: the calendar version itself (``2026.12.0``) from 2026.12.0, ``v`` + the semantic
    version for the releases before it (``v2.7.1``)."""
    return version if _CALENDAR_RE.fullmatch(version) else f"v{version}"


def release_version(name: str) -> str | None:
    match = _WHEEL_RE.match(name) or _SDIST_RE.match(name)
    return match.group("version") if match else None


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(_CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _read_limited(path: Path, limit: int) -> bytes:
    try:
        with open(path, "rb") as handle:
            data = handle.read(limit + 1)
    except OSError as exc:
        raise _Unreadable(f"cannot read {path.name}: {exc.strerror or exc}") from None
    if len(data) > limit:
        raise _Unreadable(f"{path.name} is larger than {limit // (1024 * 1024)} MiB")
    return data


def _read_json(path: Path) -> Any:
    data = _read_limited(path, _JSON_LIMIT)
    try:
        return json.loads(data.decode("utf-8"))
    except _JSON_ERRORS:
        raise _Unreadable(f"{path.name} is not JSON") from None


def parse_sums(text: str) -> dict[str, str]:
    """Map file name to lower-case digest from GNU (``digest  name``, ``digest *name``) or BSD lines.

    Names are matched by their last path part. Any other line, or one name with two digests, makes the file unusable.
    """
    entries: dict[str, str] = {}
    for number, line in enumerate(text.splitlines(), 1):
        line = line.rstrip("\r")
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        match = _SUMS_GNU.match(line) or _SUMS_BSD.match(line)
        if not match:
            raise _Unreadable(f"{SUMS_NAME} line {number} is not a SHA-256 checksum line")
        name = PurePosixPath(match.group("name").replace("\\", "/")).name
        digest = match.group("digest").lower()
        if entries.get(name, digest) != digest:
            raise _Unreadable(f"{SUMS_NAME} lists {name} twice with different digests")
        entries[name] = digest
    if not entries:
        raise _Unreadable(f"{SUMS_NAME} lists no files")
    return entries


def _load_sums(path: Path | None) -> tuple[dict[str, str] | None, str]:
    if path is None or not path.is_file():
        return None, f"neither a signed tag list nor a {SUMS_NAME} names it; check the tag row"
    try:
        return parse_sums(_read_limited(path, _SUMS_LIMIT).decode("utf-8")), f"{path.name}"
    except UnicodeDecodeError:
        return None, f"{path.name} is not UTF-8 text"
    except _Unreadable as exc:
        return None, str(exc)


def _hash_check(check: str, path: Path, digest: str, sums: dict[str, str] | None, sums_note: str,
                signed: dict[str, tuple[str, str]] | None = None) -> dict[str, Any]:
    """Compare one file with the signed tag's list when it names the file, else with an unsigned SHA256SUMS.

    Only the signed list can make the row ``verified``: a match with a SHA256SUMS file proves the files and that list
    agree, not that either came from the release, so it is ``partial``.
    """
    if signed and path.name in signed:
        expected, tag = signed[path.name]
        if expected != digest:
            return _check(check, path.name, MISMATCH, f"SHA-256 differs from the signed tag {tag} (listed {expected})",
                          sha256=digest)
        return _check(check, path.name, VERIFIED, f"matches the SHA-256 in the signed tag {tag}", sha256=digest)
    if sums is None:
        return _check(check, path.name, NOT_CHECKED, sums_note, sha256=digest)
    expected = sums.get(path.name)
    if expected is None:
        return _check(check, path.name, NOT_CHECKED, f"not listed in {sums_note}", sha256=digest)
    if expected != digest:
        return _check(check, path.name, MISMATCH, f"SHA-256 differs from {sums_note} (listed {expected})", sha256=digest)
    return _check(check, path.name, PARTIAL, f"matches {sums_note}, which nothing signs", sha256=digest)


def release_tag_message(version: str, sums_text: str) -> str:
    """The annotated release tag message: a title and the release's SHA256SUMS lines between the marker lines."""
    parse_sums(sums_text)
    lines = "\n".join(line for line in sums_text.splitlines() if line.strip())
    return (f"Auditex {version}\n\nSHA-256 of the release files that make dist builds from this commit; auditex verify "
            f"checks downloads against it.\n\n{TAG_SUMS_BEGIN}\n{lines}\n{TAG_SUMS_END}\n")


def tag_file_list(message: str) -> dict[str, str] | None:
    """The file list inside a release tag message, ``None`` when the tag carries none (releases up to 2.6.0)."""
    lines = message.splitlines()
    if TAG_SUMS_BEGIN not in lines:
        return None
    start = lines.index(TAG_SUMS_BEGIN) + 1
    if lines.count(TAG_SUMS_BEGIN) != 1 or TAG_SUMS_END not in lines[start:]:
        raise _Unreadable("the tag's SHA256SUMS block is malformed")
    return parse_sums("\n".join(lines[start:lines.index(TAG_SUMS_END, start)]))


# --- SBOM ---------------------------------------------------------------------------------------------------------

def _find_sboms(folder: Path) -> list[Path]:
    found = []
    for path in sorted(folder.iterdir()):
        lowered = path.name.lower()
        if path.is_file() and (lowered.endswith(_SBOM_SUFFIXES) or ("sbom" in lowered and lowered.endswith(".json"))):
            found.append(path)
    return found


def _sbom_component(doc: Any, filename: str) -> tuple[dict[str, Any], set[str]]:
    """The component a CycloneDX document describes and the SHA-256 digests it gives for it."""
    if not isinstance(doc, dict) or doc.get("bomFormat") != "CycloneDX":
        raise _Unreadable("not a CycloneDX JSON SBOM")
    metadata = doc.get("metadata", {})
    component = metadata.get("component", {}) if isinstance(metadata, dict) else None
    if (not isinstance(component, dict) or not isinstance(component.get("hashes", []), list)
            or not all(isinstance(component.get(key, ""), str) for key in ("name", "version"))):
        raise _Unreadable(f"{filename} has an unexpected shape for a CycloneDX SBOM")
    return component, {str(item.get("content", "")).lower() for item in component.get("hashes", [])
                       if isinstance(item, dict) and str(item.get("alg", "")).upper().replace("-", "") == "SHA256"}


def check_sbom(path: Path, sums: dict[str, str] | None, sums_note: str, versions: set[str],
               signed: dict[str, tuple[str, str]] | None = None,
               digests: dict[str, str] | None = None) -> tuple[dict[str, Any], set[str]]:
    """The SBOM's row and the checked files (keys of ``digests``) it describes, by its file name or the SHA-256 it names."""
    digests = digests or {}
    described = path.name[:-len(".cdx.json")] if path.name.endswith(".cdx.json") else ""
    covers = {described} & set(digests)
    if not path.is_file():
        return _check("sbom", path.name, NOT_CHECKED, "no such file"), covers
    hashed = _hash_check("sbom", path, sha256_file(path), sums, sums_note, signed)
    if hashed["status"] == MISMATCH:
        return hashed, covers
    try:
        doc = _read_json(path)
        component, hashes_listed = _sbom_component(doc, path.name)
    except _Unreadable as exc:
        return _check("sbom", path.name, NOT_CHECKED, str(exc), sha256=hashed["sha256"]), covers
    covers |= {name for name, digest in digests.items() if digest in hashes_listed}
    name, version = component.get("name"), component.get("version")
    if name != PROJECT or version not in versions:
        return _check("sbom", path.name, MISMATCH,
                      f"describes {name or 'no component'} {version or ''}".rstrip() + f", not {PROJECT} "
                      + " or ".join(sorted(versions)), sha256=hashed["sha256"]), covers
    # The SBOM names its artefact by SHA-256; it must be the file its own name points at, when that file is here.
    if described in digests and hashes_listed and digests[described] not in hashes_listed:
        return _check("sbom", path.name, MISMATCH, f"describes a file with another SHA-256 than {described}",
                      sha256=hashed["sha256"]), covers
    spec = doc.get("specVersion")
    if hashed["status"] != VERIFIED:
        status = PARTIAL if hashed["status"] == PARTIAL else NOT_CHECKED
        return _check("sbom", path.name, status,
                      f"CycloneDX {spec} for {PROJECT} {version}; hash {hashed['detail']}",
                      sha256=hashed["sha256"]), covers
    return _check("sbom", path.name, VERIFIED, f"CycloneDX {spec} for {PROJECT} {version}; hash {hashed['detail']}",
                  sha256=hashed["sha256"]), covers


# --- signed tag ---------------------------------------------------------------------------------------------------

def _git_env() -> dict[str, str]:
    env = dict(os.environ)
    env.update(GIT_TERMINAL_PROMPT="0", LC_ALL="C", LANG="C")
    return env


def _git(repo: Path, *args: str, extra: Iterable[str] = ()) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *extra, *args],
        capture_output=True, text=True, env=_git_env(), timeout=_GIT_TIMEOUT, check=False,
        stdin=subprocess.DEVNULL,
    )


def _git_failure_detail(exc: OSError | subprocess.TimeoutExpired, action: str) -> str:
    outcome = "timed out" if isinstance(exc, subprocess.TimeoutExpired) else "could not run"
    return f"git {outcome} while {action}"


def _first_line(text: str) -> str:
    return next((line.strip() for line in text.splitlines() if line.strip()), "no output")


def _is_auditex_checkout(checkout: Path) -> bool:
    try:
        project = tomllib.loads(_read_limited(checkout / "pyproject.toml", _SUMS_LIMIT).decode("utf-8")).get("project")
    except (ValueError, RecursionError):
        return False
    return isinstance(project, dict) and project.get("name") == PROJECT


def check_tag(version: str, *, repo: Path | None, allowed_signers: Path | None,
              cwd: Path | None = None) -> tuple[dict[str, Any], dict[str, str] | None]:
    """The tag row and, when the signature verified, the file list its message carries (``None`` if none)."""
    row, message = _check_tag_signature(version, repo=repo, allowed_signers=allowed_signers, cwd=cwd)
    if row["status"] != VERIFIED or message is None:
        return row, None
    try:
        return row, tag_file_list(message)
    except _Unreadable as exc:
        return {**row, "status": NOT_CHECKED, "detail": f"{row['detail']}; {exc}"}, None


def _check_tag_signature(version: str, *, repo: Path | None, allowed_signers: Path | None,
                         cwd: Path | None = None) -> tuple[dict[str, Any], str | None]:
    tag = release_tag(version)
    if shutil.which("git") is None:
        return _check("tag", tag, NOT_CHECKED, "install git to check the signed release tag"), None
    base = repo if repo is not None else (cwd or Path.cwd())
    try:
        top = _git(base, "rev-parse", "--show-toplevel")
    except (OSError, subprocess.TimeoutExpired) as exc:
        return _check("tag", tag, NOT_CHECKED, _git_failure_detail(exc, "locating the checkout")), None
    if top.returncode != 0:
        detail = ("the --repo folder is not a git checkout" if repo is not None
                  else "not run inside a git checkout of Auditex; run from a clone or pass --repo")
        return _check("tag", tag, NOT_CHECKED, detail), None
    checkout = Path(top.stdout.strip())
    if repo is None and not _is_auditex_checkout(checkout):
        # Another project's tag of the same name says nothing about these files.
        return _check("tag", tag, NOT_CHECKED, "the current folder is in a git checkout of another project; run from a "
                      "clone of Auditex or pass --repo"), None
    ref = f"refs/tags/{tag}"
    try:
        kind = _git(checkout, "cat-file", "-t", ref)
        if kind.returncode != 0:
            return _check("tag", tag, NOT_CHECKED, f"tag {tag} is not in this checkout; git fetch --tags"), None
        if kind.stdout.strip() != "tag":
            return _check("tag", tag, MISMATCH, f"{tag} is a lightweight tag; release tags are annotated and signed"), None
        # Every later git call names the tag object itself, so the ref cannot move between reading and verifying it.
        tag_object = _git(checkout, "rev-parse", "--verify", "--quiet", ref)
        obj = tag_object.stdout.strip()
        if tag_object.returncode != 0 or not obj:
            return _check("tag", tag, NOT_CHECKED, "git could not resolve the release tag object"), None
        tag_commit = _git(checkout, "rev-parse", f"{obj}^{{commit}}")
        commit = tag_commit.stdout.strip()
        if tag_commit.returncode != 0 or not commit:
            return _check("tag", tag, NOT_CHECKED, "git could not resolve the release tag's commit"), None
        tag_body = _git(checkout, "cat-file", "tag", obj)
        if tag_body.returncode != 0:
            return _check("tag", tag, NOT_CHECKED, "git could not read the release tag object", commit=commit), None
    except (OSError, subprocess.TimeoutExpired) as exc:
        return _check("tag", tag, NOT_CHECKED, _git_failure_detail(exc, "reading the release tag")), None
    body = tag_body.stdout
    header, _, message = body.partition("\n\n")
    if f"\ntag {tag}\n" not in f"\n{header}\n":
        return _check("tag", tag, MISMATCH, f"the tag object under {ref} is not the {tag} tag", commit=commit), None
    if "-----BEGIN SSH SIGNATURE-----" not in body:
        signed = "-----BEGIN PGP SIGNATURE-----" in body
        return _check("tag", tag, MISMATCH, f"{tag} is {'OpenPGP-signed' if signed else 'not signed'}; release tags "
                      "are signed with the Auditex SSH release key", commit=commit), None
    message = message.split("-----BEGIN SSH SIGNATURE-----", 1)[0]
    if shutil.which("ssh-keygen") is None:
        return _check("tag", tag, NOT_CHECKED, "install OpenSSH (ssh-keygen) to check the SSH tag signature",
                      commit=commit), None
    with tempfile.TemporaryDirectory(prefix="auditex-verify-") as scratch:
        # git runs in the checkout (-C), so a relative allowed-signers path is made absolute first.
        signers = allowed_signers.resolve() if allowed_signers is not None else None
        if signers is None:
            signers = Path(scratch) / "allowed_signers"
            signers.write_text("".join(f'{principal} namespaces="git" {key}\n' for principal, key in RELEASE_SIGNERS),
                               encoding="ascii")
        extra = ("-c", "gpg.ssh.program=ssh-keygen", "-c", f"gpg.ssh.allowedSignersFile={signers}")
        try:
            result = _git(checkout, "verify-tag", "--raw", obj, extra=extra)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return _check("tag", tag, NOT_CHECKED, _git_failure_detail(exc, "verifying the release tag"),
                          commit=commit), None
    output = result.stdout + result.stderr
    good = re.search(r'Good "git" signature (?:for (?P<principal>.+?) )?with (?P<type>\S+) key (?P<key>SHA256:\S+)', output)
    trust = "the Auditex release key" if allowed_signers is None else "the --allowed-signers file"
    if result.returncode == 0 and good and good.group("principal"):
        return _check("tag", tag, VERIFIED, f"signed by {good.group('principal')} ({good.group('key')}), trusted by {trust}",
                      signer=good.group("principal"), key=good.group("key"), commit=commit), message
    if good and "No principal matched" in output:
        return _check("tag", tag, MISMATCH, f"signed by key {good.group('key')}, which is not in {trust}",
                      key=good.group("key"), commit=commit), None
    if "verification failed" in output.lower() or "could not verify signature" in output.lower():
        return _check("tag", tag, MISMATCH, f"the signature on {tag} does not match the tag", commit=commit), None
    return _check("tag", tag, NOT_CHECKED, f"git verify-tag: {_first_line(output)}", commit=commit), None


def _bind_tag(row: dict[str, Any], listed: dict[str, str] | None, digests: dict[str, str]) -> dict[str, Any]:
    """Hold a tag whose signature verified to the files: it vouches for them only through the list it carries."""
    if row["status"] != VERIFIED:
        return row
    if listed is None:
        return {**row, "status": PARTIAL,
                "detail": f"{row['detail']}; the tag lists no release file hashes (releases up to 2.6.0), so it does "
                          "not vouch for these files: rebuild from the tag (docs/development/release-verification.md)"}
    differ = sorted(name for name, digest in digests.items() if name in listed and listed[name] != digest)
    if differ:
        return {**row, "status": MISMATCH, "detail": f"{row['detail']}; {', '.join(differ)} differ from the SHA-256 "
                                                      "the signed tag lists"}
    unlisted = sorted(name for name in digests if name not in listed)
    if unlisted:
        return {**row, "status": MISMATCH, "detail": f"{row['detail']}; {', '.join(unlisted)} not among the files the "
                                                      "signed tag lists"}
    return {**row, "detail": f"{row['detail']}; {len(digests)} file(s) match the SHA-256 list in the tag"}


# --- PEP 740 provenance -------------------------------------------------------------------------------------------

def _b64(value: Any, what: str) -> bytes:
    if not isinstance(value, str):
        raise _Unreadable(f"attestation has no {what}")
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise _Unreadable(f"attestation {what} is not base64") from None


def _der_string(raw: bytes) -> str:
    """A DER UTF8String/IA5String/PrintableString value; other bytes are read as text (legacy Fulcio extensions)."""
    if len(raw) >= 2 and raw[0] in (0x0C, 0x16, 0x13):
        length, offset = raw[1], 2
        if length & 0x80:
            count = length & 0x7F
            length, offset = int.from_bytes(raw[2:2 + count], "big"), 2 + count
        raw = raw[offset:offset + length]
    return raw.decode("utf-8", "replace")


def _cert_extension(cert: Any, *oids: str) -> str | None:
    from cryptography import x509

    for oid in oids:
        try:
            ext = cert.extensions.get_extension_for_oid(x509.ObjectIdentifier(oid))
        except x509.ExtensionNotFound:
            continue
        value = getattr(ext.value, "value", None)
        if isinstance(value, bytes):
            return _der_string(value)
    return None


def _verify_dsse(cert: Any, statement: bytes, signature: bytes) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

    pae = b"DSSEv1 %d %s %d %s" % (len(_DSSE_PAYLOAD_TYPE), _DSSE_PAYLOAD_TYPE, len(statement), statement)
    key = cert.public_key()
    try:
        if isinstance(key, ec.EllipticCurvePublicKey):
            digest = {384: hashes.SHA384(), 521: hashes.SHA512()}.get(key.curve.key_size, hashes.SHA256())
            key.verify(signature, pae, ec.ECDSA(digest))
        elif isinstance(key, ed25519.Ed25519PublicKey):
            key.verify(signature, pae)
        elif isinstance(key, rsa.RSAPublicKey):
            key.verify(signature, pae, padding.PKCS1v15(), hashes.SHA256())
        else:
            return False
    except (InvalidSignature, ValueError):
        return False
    return True


def _repo_matches(value: str, expected: str) -> bool:
    value = value.strip().rstrip("/").lower()
    expected = expected.strip().strip("/").lower()
    return value in (expected, f"https://github.com/{expected}")


def _expected_identity(expected_repo: str, version: str) -> dict[str, str]:
    repo = expected_repo.strip().strip("/")
    ref = f"refs/tags/{release_tag(version)}"
    return {"issuer": GITHUB_ACTIONS_ISSUER, "repository": f"https://github.com/{repo}", "ref": ref,
            "config": f"https://github.com/{repo}/.github/workflows/{TRUSTED_WORKFLOW}@{ref}"}


def _publisher_problem(publisher: Any, expected_repo: str) -> str | None:
    """Why a PEP 740 bundle's publisher is not this project's Trusted Publisher, or ``None`` when it is."""
    if not isinstance(publisher, dict):
        return "provenance names no publisher"
    kind = publisher.get("kind")
    if kind != "GitHub":
        return f"published by a {kind or 'unnamed'} publisher, not the GitHub Trusted Publisher {expected_repo}"
    repository = publisher.get("repository")
    if not isinstance(repository, str) or not _repo_matches(repository, expected_repo):
        return f"publisher is {repository or 'no repository'}, not {expected_repo}"
    if publisher.get("workflow") != TRUSTED_WORKFLOW:
        return f"published by workflow {publisher.get('workflow') or 'none'}, not {TRUSTED_WORKFLOW}"
    if publisher.get("environment") != TRUSTED_ENVIRONMENT:
        return f"published from environment {publisher.get('environment') or 'none'}, not {TRUSTED_ENVIRONMENT}"
    return None


def _inspect_attestation(att: Any, filename: str, digest: str, version: str, expected_repo: str) -> tuple[str, str, dict[str, Any]]:
    """The standard-library and ``cryptography`` checks of one attestation; never the certificate chain."""
    if not isinstance(att, dict) or not isinstance(att.get("envelope"), dict):
        raise _Unreadable("not a PEP 740 attestation")
    envelope = att["envelope"]
    material = att.get("verification_material")
    if not isinstance(material, dict):
        raise _Unreadable("attestation has no verification material")
    statement_bytes = _b64(envelope.get("statement"), "statement")
    signature = _b64(envelope.get("signature"), "signature")
    try:
        statement = json.loads(statement_bytes)
    except _JSON_ERRORS:
        raise _Unreadable("attestation statement is not JSON") from None
    subjects = statement.get("subject") if isinstance(statement, dict) else None
    if not isinstance(subjects, list):
        raise _Unreadable("attestation statement has no subject")
    named = [item for item in subjects if isinstance(item, dict) and item.get("name") == filename]
    if not named:
        names = ", ".join(str(item.get("name")) for item in subjects if isinstance(item, dict)) or "nothing"
        return MISMATCH, f"attestation is for {names}, not {filename}", {}
    if not any(isinstance(item.get("digest"), dict) and str(item["digest"].get("sha256", "")).lower() == digest
               for item in named):
        return MISMATCH, "attestation names a different SHA-256 for this file", {}
    try:
        from cryptography import x509
    except ImportError:  # pragma: no cover - cryptography is a shipped dependency
        return PARTIAL, "file name and digest match; signature not checked: install cryptography", {}
    try:
        cert = x509.load_der_x509_certificate(_b64(material.get("certificate"), "certificate"))
    except ValueError as exc:
        raise _Unreadable(f"attestation certificate is unreadable: {exc}") from None
    if not _verify_dsse(cert, statement_bytes, signature):
        return MISMATCH, "attestation signature does not match its certificate", {}
    info: dict[str, Any] = {}
    issuer = _cert_extension(cert, _OID_ISSUER_V2)
    repository = _cert_extension(cert, _OID_SOURCE_REPOSITORY_URI)
    ref = _cert_extension(cert, _OID_SOURCE_REPOSITORY_REF)
    config = _cert_extension(cert, _OID_BUILD_CONFIG_URI)
    environment = _cert_extension(cert, _OID_DEPLOYMENT_ENVIRONMENT)
    if repository:
        info["repository"] = repository
    if ref:
        info["ref"] = ref
    # Every part of the signing identity must be this project's publish workflow at this version's tag; a missing
    # part is someone else's identity, not an unknown one.
    expected = _expected_identity(expected_repo, version)
    if issuer != expected["issuer"]:
        return MISMATCH, f"signed by an identity from {issuer or 'no issuer'}, not GitHub Actions", info
    if repository is None or not _repo_matches(repository, expected_repo):
        return MISMATCH, f"published from {repository or 'no repository'}, not {expected_repo}", info
    if ref != expected["ref"]:
        return MISMATCH, f"published from {ref or 'no ref'}, not {expected['ref']}", info
    if config is None or config.strip() != expected["config"]:
        return MISMATCH, f"signed by workflow {config or 'none'}, not {TRUSTED_WORKFLOW} at {expected['ref']}", info
    if environment != TRUSTED_ENVIRONMENT:
        return MISMATCH, f"signed from environment {environment or 'none'}, not {TRUSTED_ENVIRONMENT}", info
    return PARTIAL, f"file name, digest, signature and publisher identity match; {_FULL_CHECK_HINT}", info


def _trusted_publisher_policy(repository: str, version: str) -> Any:
    """The sigstore-python policy for this project's Trusted Publisher at the release tag's ref.

    Stricter than pypi-attestations' own GitHub publisher policy, which pins neither the ref nor the environment.
    sigstore-python has no policy for the environment; ``_inspect_attestation`` reads it from the same certificate.
    """
    from sigstore.verify import policy  # type: ignore[import-not-found]

    expected = _expected_identity(repository, version)
    return policy.AllOf([
        policy.OIDCIssuerV2(expected["issuer"]),
        policy.OIDCSourceRepositoryURI(expected["repository"]),
        policy.OIDCSourceRepositoryRef(expected["ref"]),
        policy.OIDCBuildConfigURI(expected["config"]),
    ])


def _full_check(attestations: list[Any], filename: str, digest: str, version: str, expected_repo: str,
                offline: bool) -> tuple[str, str] | None:
    """Sigstore verification through ``pypi-attestations`` when it is installed; ``None`` when it is not.

    Every attestation is checked against this project's Trusted Publisher policy, never the publisher the document
    names for itself.
    """
    try:
        import pypi_attestations  # type: ignore[import-not-found]
    except ImportError:
        return None
    verification_error = getattr(pypi_attestations, "VerificationError", None)
    try:
        identity = _trusted_publisher_policy(expected_repo, version)
        dist = pypi_attestations.Distribution(name=filename, digest=digest)
        for raw in attestations:
            pypi_attestations.Attestation.model_validate(raw).verify(identity, dist, offline=offline)
    except ImportError as exc:
        return NOT_CHECKED, f"pypi-attestations is missing part of sigstore ({exc}); upgrade it"
    except TypeError as exc:
        return NOT_CHECKED, f"pypi-attestations could not verify offline ({exc}); upgrade it"
    except Exception as exc:  # noqa: BLE001 - the optional package's errors are reported, never raised
        if verification_error is not None and isinstance(exc, verification_error):
            return MISMATCH, f"Sigstore verification failed: {exc}"
        return NOT_CHECKED, f"pypi-attestations could not check this provenance: {type(exc).__name__}: {exc}"
    return VERIFIED, "Sigstore verification passed (pypi-attestations)"


_RANK = {MISMATCH: 3, NOT_CHECKED: 2, PARTIAL: 1, VERIFIED: 0}


def check_provenance_doc(doc: Any, filename: str, digest: str, version: str, *, expected_repo: str,
                         offline: bool, source: str) -> dict[str, Any]:
    if isinstance(doc, dict) and isinstance(doc.get("attestation_bundles"), list):
        bundles = [(bundle.get("publisher"), bundle.get("attestations")) for bundle in doc["attestation_bundles"]
                   if isinstance(bundle, dict)]
    elif isinstance(doc, dict) and "envelope" in doc:
        bundles = [(None, [doc])]
    else:
        return _check("attestation", filename, NOT_CHECKED, f"{source} is not a PEP 740 provenance or attestation")
    bare = not (isinstance(doc, dict) and "attestation_bundles" in doc)
    worst, detail, info = None, "", {}
    checked: list[Any] = []
    try:
        for publisher, attestations in bundles:
            if not bare:
                if isinstance(publisher, dict):
                    info["publisher"] = {key: publisher.get(key) for key in ("kind", "repository", "workflow",
                                                                             "environment")}
                problem = _publisher_problem(publisher, expected_repo)
                if problem:
                    return _check("attestation", filename, MISMATCH, problem, source=source, **info)
            for att in attestations if isinstance(attestations, list) else []:
                one_status, one_detail, one_info = _inspect_attestation(att, filename, digest, version, expected_repo)
                info.update(one_info)
                if one_status == MISMATCH:
                    return _check("attestation", filename, MISMATCH, one_detail, source=source, **info)
                checked.append(att)
                if worst is None or _RANK[one_status] > _RANK[worst]:
                    worst, detail = one_status, one_detail
    except _Unreadable as exc:
        return _check("attestation", filename, NOT_CHECKED, f"{source}: {exc}", source=source, **info)
    except (TypeError, AttributeError, KeyError) as exc:
        return _check("attestation", filename, NOT_CHECKED, f"{source} has an unexpected shape ({type(exc).__name__})",
                      source=source, **info)
    if worst is None:
        return _check("attestation", filename, NOT_CHECKED, f"{source} holds no attestations", source=source)
    full = _full_check(checked, filename, digest, version, expected_repo, offline)
    if full is None:
        return _check("attestation", filename, worst, detail, source=source, **info)
    # The full check only adds the certificate chain and transparency log: it lifts a clean "partial" to "verified"
    # and never hides a worse result from the identity checks above.
    if full[0] == VERIFIED and worst == PARTIAL:
        return _check("attestation", filename, VERIFIED, full[1], source=source, **info)
    if _RANK[full[0]] >= _RANK[worst]:
        return _check("attestation", filename, full[0], full[1], source=source, **info)
    return _check("attestation", filename, worst, detail, source=source, **info)


def _no_netrc(request: Any) -> Any:
    """A requests ``auth`` that changes nothing: with one set, requests never adds a ``.netrc`` password."""
    return request


def _fetch_provenance(filename: str, version: str) -> tuple[Any | None, str]:
    """One GET of public PEP 740 provenance from PyPI; only the file name and version are sent. No redirects."""
    import requests

    url = PYPI_INTEGRITY_URL.format(project=PROJECT, version=urllib.parse.quote(version, safe=""),
                                    filename=urllib.parse.quote(filename, safe=""))
    headers = {"Accept": PYPI_INTEGRITY_ACCEPT, "User-Agent": f"{PROJECT}-verify"}
    try:
        with requests.get(url, headers=headers, timeout=_FETCH_TIMEOUT, stream=True, allow_redirects=False,
                          auth=_no_netrc) as response:
            if response.status_code == 404:
                return None, "PyPI has no provenance for this file"
            if response.status_code != 200:
                return None, f"could not fetch provenance from PyPI: HTTP {response.status_code}"
            body, size = [], 0
            for chunk in response.iter_content(chunk_size=65536):
                size += len(chunk)
                if size > _JSON_LIMIT:
                    return None, "PyPI provenance is too large"
                body.append(chunk)
    except requests.RequestException as exc:
        return None, f"could not fetch provenance from PyPI: {type(exc).__name__}"
    try:
        return json.loads(b"".join(body).decode("utf-8")), "PyPI integrity API"
    except _JSON_ERRORS:
        return None, "PyPI provenance is not JSON"


def check_attestation(path: Path, digest: str, version: str, *, provenance: Path | None, fetch: bool,
                      expected_repo: str) -> dict[str, Any]:
    filename = path.name
    if fetch:
        # PyPI's copy is the evidence asked for: a provenance file next to the download never stands in for it.
        doc, note = _fetch_provenance(filename, version)
        if doc is None:
            return _check("attestation", filename, NOT_CHECKED, note)
        return check_provenance_doc(doc, filename, digest, version, expected_repo=expected_repo, offline=False,
                                    source=note)
    candidates = [provenance] if provenance is not None else [path.with_name(filename + suffix)
                                                               for suffix in _PROVENANCE_SUFFIXES]
    for candidate in candidates:
        if candidate is not None and candidate.is_file():
            try:
                doc = _read_json(candidate)
            except _Unreadable as exc:
                return _check("attestation", filename, NOT_CHECKED, str(exc), source=candidate.name)
            return check_provenance_doc(doc, filename, digest, version, expected_repo=expected_repo,
                                        offline=True, source=candidate.name)
    if provenance is not None:
        return _check("attestation", filename, NOT_CHECKED, f"{provenance.name} does not exist")
    return _check("attestation", filename, NOT_CHECKED,
                  "no PEP 740 provenance next to the file; save it from PyPI or pass --fetch-provenance")


# --- whole run ----------------------------------------------------------------------------------------------------

def _resolve_target(target: Path) -> tuple[Path | None, list[Path], str]:
    if target.is_dir():
        files = [path for path in sorted(target.iterdir()) if path.is_file() and release_version(path.name)]
        if not files:
            return target, [], f"no Auditex wheel or sdist in {target.name or 'the folder'}"
        return target, files, ""
    if not target.is_file():
        return None, [], f"{target.name} does not exist"
    if release_version(target.name) is None:
        return None, [], f"{target.name} is not an Auditex wheel or sdist"
    return target.parent, [target], ""


def authenticated_files(checks: list[dict[str, Any]], artefacts: list[str]) -> list[str]:
    """Files whose bytes a trusted source vouches for: the signed tag's list, or this project's PyPI attestation."""
    tags = {row["subject"] for row in checks if row["check"] == "tag" and row["status"] == VERIFIED}
    attested = {row["subject"] for row in checks if row["check"] == "attestation" and row["status"] == VERIFIED}
    return [name for name in artefacts if release_tag(release_version(name) or "") in tags or name in attested]


def _incomplete_requirements(checks: list[dict[str, Any]], required: Iterable[str]) -> list[str]:
    incomplete = []
    for kind in required:
        rows = [row for row in checks if row["check"] == kind]
        if not rows or any(row["status"] != VERIFIED for row in rows):
            incomplete.append(kind)
    return incomplete


def overall_exit(checks: list[dict[str, Any]], artefacts: list[str], required: Iterable[str]) -> int:
    if any(row["status"] == MISMATCH for row in checks):
        return EXIT_MISMATCH
    if not artefacts or authenticated_files(checks, artefacts) != artefacts:
        return EXIT_NOT_CHECKED
    if _incomplete_requirements(checks, required):
        return EXIT_NOT_CHECKED
    return EXIT_VERIFIED


def verify_release(
    target: str | Path,
    *,
    sums: str | Path | None = None,
    sbom: str | Path | None = None,
    provenance: str | Path | None = None,
    repo: str | Path | None = None,
    allowed_signers: str | Path | None = None,
    fetch_provenance: bool = False,
    expected_repository: str = DEFAULT_REPOSITORY,
    require: Iterable[str] = (),
) -> dict[str, Any]:
    required = sorted(set(require))
    folder, artefacts, problem = _resolve_target(Path(target))
    checks: list[dict[str, Any]] = []
    if problem:
        checks.append(_check("target", Path(target).name, NOT_CHECKED, problem))
        return _payload(checks, [], set(), required)
    assert folder is not None
    sums_path = Path(sums) if sums is not None else folder / SUMS_NAME
    sums_map, sums_note = _load_sums(sums_path)
    digests = {path.name: sha256_file(path) for path in artefacts}
    versions = {release_version(path.name) or "" for path in artefacts}
    # The signed tag first: its file list, once the signature verified, is the trusted source for every hash below.
    tag_rows: list[dict[str, Any]] = []
    signed: dict[str, tuple[str, str]] = {}
    for version in sorted(versions):
        row, listed = check_tag(version, repo=Path(repo) if repo is not None else None,
                                allowed_signers=Path(allowed_signers) if allowed_signers is not None else None)
        mine = {name: digest for name, digest in digests.items() if release_version(name) == version}
        tag_rows.append(_bind_tag(row, listed, mine))
        signed.update({name: (digest, release_tag(version)) for name, digest in (listed or {}).items()})
    for path in artefacts:
        checks.append(_hash_check("sha256", path, digests[path.name], sums_map, sums_note, signed))
    sbom_paths = [Path(sbom)] if sbom is not None else _find_sboms(folder)
    without_sbom = set(digests)
    for path in sbom_paths:
        row, covers = check_sbom(path, sums_map, sums_note, versions, signed, digests)
        checks.append(row)
        without_sbom -= covers
    if not sbom_paths:
        checks.append(_check("sbom", "-", NOT_CHECKED, "no CycloneDX SBOM next to the files; pass --sbom"))
    else:
        # The release has one SBOM per file: another file's SBOM says nothing about this one.
        checks.extend(_check("sbom", name, NOT_CHECKED, "none of the SBOMs checked here describes this file")
                      for name in sorted(without_sbom))
    checks.extend(tag_rows)
    for path in artefacts:
        checks.append(check_attestation(path, digests[path.name], release_version(path.name) or "",
                                        provenance=Path(provenance) if provenance is not None else None,
                                        fetch=fetch_provenance, expected_repo=expected_repository))
    return _payload(checks, [path.name for path in artefacts], versions, required)


def _payload(checks: list[dict[str, Any]], artefacts: list[str], versions: set[str], required: list[str]) -> dict[str, Any]:
    code = overall_exit(checks, artefacts, required)
    status = {EXIT_VERIFIED: VERIFIED, EXIT_MISMATCH: MISMATCH, EXIT_NOT_CHECKED: NOT_CHECKED}[code]
    return {
        "schema": "auditex.verify/1",
        "status": status,
        "exit_code": code,
        "version": next(iter(versions)) if len(versions) == 1 else sorted(versions) or None,
        "files": artefacts,
        "authenticated": authenticated_files(checks, artefacts),
        "required": required,
        "checks": checks,
    }


def _printable(value: Any) -> str:
    """Text from the files under test, with every character a terminal could act on shown as ``<U+001B>``."""
    return "".join(char if char.isprintable() else f"<U+{ord(char):04X}>" for char in str(value))


_LABEL = {VERIFIED: "verified", PARTIAL: "partial", MISMATCH: "MISMATCH", NOT_CHECKED: "not checked"}


def render_text(payload: dict[str, Any], width: int | None = None) -> str:
    headline = {VERIFIED: "VERIFIED", MISMATCH: "MISMATCH", NOT_CHECKED: "COULD NOT CHECK"}[payload["status"]]
    hashes = [row["status"] for row in payload["checks"] if row["check"] == "sha256"]
    if payload["status"] == NOT_CHECKED:
        if payload["files"] and payload["authenticated"] == payload["files"]:
            incomplete = _incomplete_requirements(payload["checks"], payload["required"])
            if incomplete:
                headline = "AUTHENTICATED; REQUIRED CHECK INCOMPLETE: " + ", ".join(incomplete)
        elif not payload["authenticated"] and hashes and set(hashes) <= {PARTIAL, VERIFIED}:
            headline = "CONSISTENT, NOT AUTHENTICATED"
    lines = [f"auditex verify: {headline} (exit {payload['exit_code']})"]
    columns = _terminal_columns() if width is None else max(40, width)
    rows = [{**row, "subject": _printable(row["subject"]), "detail": _printable(row["detail"] or "")}
            for row in payload["checks"]]
    # One long subject must not pad every row: the subject column is capped, and a subject that does not fit is
    # printed whole on its own line with the status and detail on the line below it.
    subject_width = min(max((len(row["subject"]) for row in rows), default=0), max(16, columns // 3))
    for row in rows:
        label = _LABEL[row["status"]]
        subject = row["subject"]
        if len(subject) <= subject_width:
            head = f"  {row['check']:<12} {subject:<{subject_width}}  {label:<11}  "
            if len(head) + len(row["detail"]) <= columns:
                lines.append(f"{head}{row['detail']}".rstrip())
                continue
            lines.append(f"  {row['check']:<12} {subject}")
        else:
            lines.append(f"  {row['check']:<12} {subject}")
        tail = f"      {label}"
        wrapped = textwrap.wrap(
            str(row["detail"]), width=columns, initial_indent=f"{tail}  ", subsequent_indent="        ",
            break_long_words=False, break_on_hyphens=False,
        ) if row["detail"] else [tail]
        lines.extend(wrapped)
    return "\n".join(lines) + "\n"


def _terminal_columns() -> int:
    try:
        columns = int(os.environ.get("COLUMNS", ""))
    except ValueError:
        columns = 0
    return max(40, columns or shutil.get_terminal_size(fallback=(80, 24)).columns)
