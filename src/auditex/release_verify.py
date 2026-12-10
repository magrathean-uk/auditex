"""Verify downloaded Auditex release files: ``auditex verify <wheel|sdist|folder>``.

Checks, each reported on its own:

* ``sha256``: every wheel and sdist against a ``SHA256SUMS`` file (given, or next to the files). This is the core
  check; without it the result is "could not check".
* ``sbom``: a CycloneDX JSON SBOM next to the files, by its hash in ``SHA256SUMS`` and by the name and version it
  describes.
* ``tag``: inside a git checkout, the annotated tag ``vX.Y.Z`` through ``git verify-tag``, trusting only the Auditex
  release signing key (or an allowed-signers file the operator names), and the signer it reports.
* ``attestation``: PEP 740 provenance for each file, read from ``<file>.provenance``, ``<file>.provenance.json`` or
  ``<file>.publish.attestation`` next to it, from ``--provenance``, or from PyPI's integrity API only when the operator
  passes ``--fetch-provenance``. The full Sigstore check needs the optional ``pypi-attestations`` package; without it
  the statement's file name and digest, the DSSE signature against its certificate and the publisher repository and
  tag in that certificate are checked, and the result says the certificate chain and transparency log were not.

Read-only: nothing in the release folder or the checkout is written; the tag check writes the pinned allowed-signers
line to a private temporary folder that is removed afterwards. Offline unless ``--fetch-provenance`` is given.

Exit codes: 0 verified, 1 a check contradicts the files (mismatch), 2 could not check (core evidence missing, or a
``--require``d check did not verify).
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
_SBOM_SUFFIXES = (".cdx.json", ".cyclonedx.json")
_PROVENANCE_SUFFIXES = (".provenance", ".provenance.json", ".publish.attestation")
_SUMS_LIMIT = 1024 * 1024
_JSON_LIMIT = 16 * 1024 * 1024
_FETCH_TIMEOUT = 30
_GIT_TIMEOUT = 60
_CHUNK = 1024 * 1024

# This project's PyPI Trusted Publisher: the only signing identity an attestation may carry. The repository can be
# changed with --expect-repository (a fork); the workflow, the environment and the tag ref cannot.
TRUSTED_WORKFLOW = "publish.yml"
TRUSTED_ENVIRONMENT = "pypi"
GITHUB_ACTIONS_ISSUER = "https://token.actions.githubusercontent.com"

# Fulcio certificate extensions (Sigstore OID registry), DER-string forms: the OIDC issuer, the source repository and
# ref, and the build config URI (the top-level workflow file at a ref).
_OID_ISSUER_V2 = "1.3.6.1.4.1.57264.1.8"
_OID_SOURCE_REPOSITORY_URI = "1.3.6.1.4.1.57264.1.12"
_OID_SOURCE_REPOSITORY_REF = "1.3.6.1.4.1.57264.1.14"
_OID_BUILD_CONFIG_URI = "1.3.6.1.4.1.57264.1.18"
_DSSE_PAYLOAD_TYPE = b"application/vnd.in-toto+json"
_FULL_CHECK_HINT = "certificate chain and transparency log not checked: install pypi-attestations for the full Sigstore check"


class _Unreadable(ValueError):
    """Evidence that exists but cannot be read or parsed: the check it feeds is "not checked"."""


def _check(check: str, subject: str, status: str, detail: str, **extra: Any) -> dict[str, Any]:
    return {"check": check, "subject": subject, "status": status, "detail": detail, **extra}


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
    try:
        return json.loads(_read_limited(path, _JSON_LIMIT).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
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
        return None, f"no {SUMS_NAME} next to the files; pass --sums"
    try:
        return parse_sums(_read_limited(path, _SUMS_LIMIT).decode("utf-8")), f"{path.name}"
    except UnicodeDecodeError:
        return None, f"{path.name} is not UTF-8 text"
    except _Unreadable as exc:
        return None, str(exc)


def _hash_check(check: str, path: Path, digest: str, sums: dict[str, str] | None, sums_note: str) -> dict[str, Any]:
    if sums is None:
        return _check(check, path.name, NOT_CHECKED, sums_note, sha256=digest)
    expected = sums.get(path.name)
    if expected is None:
        return _check(check, path.name, NOT_CHECKED, f"not listed in {sums_note}", sha256=digest)
    if expected != digest:
        return _check(check, path.name, MISMATCH, f"SHA-256 differs from {sums_note} (listed {expected})", sha256=digest)
    return _check(check, path.name, VERIFIED, f"matches {sums_note}", sha256=digest)


# --- SBOM ---------------------------------------------------------------------------------------------------------

def _find_sboms(folder: Path) -> list[Path]:
    found = []
    for path in sorted(folder.iterdir()):
        lowered = path.name.lower()
        if path.is_file() and (lowered.endswith(_SBOM_SUFFIXES) or ("sbom" in lowered and lowered.endswith(".json"))):
            found.append(path)
    return found


def check_sbom(path: Path, sums: dict[str, str] | None, sums_note: str, versions: set[str]) -> dict[str, Any]:
    if not path.is_file():
        return _check("sbom", path.name, NOT_CHECKED, "no such file")
    hashed = _hash_check("sbom", path, sha256_file(path), sums, sums_note)
    if hashed["status"] == MISMATCH:
        return hashed
    try:
        doc = _read_json(path)
    except _Unreadable as exc:
        return _check("sbom", path.name, NOT_CHECKED, str(exc), sha256=hashed["sha256"])
    if not isinstance(doc, dict) or doc.get("bomFormat") != "CycloneDX":
        return _check("sbom", path.name, NOT_CHECKED, "not a CycloneDX JSON SBOM", sha256=hashed["sha256"])
    component = (doc.get("metadata") or {}).get("component") or {}
    name, version = component.get("name"), component.get("version")
    if name != PROJECT or version not in versions:
        return _check("sbom", path.name, MISMATCH,
                      f"describes {name or 'no component'} {version or ''}".rstrip() + f", not {PROJECT} "
                      + " or ".join(sorted(versions)), sha256=hashed["sha256"])
    spec = doc.get("specVersion")
    if hashed["status"] != VERIFIED:
        return _check("sbom", path.name, NOT_CHECKED,
                      f"CycloneDX {spec} for {PROJECT} {version}; hash {hashed['detail']}", sha256=hashed["sha256"])
    return _check("sbom", path.name, VERIFIED, f"CycloneDX {spec} for {PROJECT} {version}; hash {hashed['detail']}",
                  sha256=hashed["sha256"])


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


def _first_line(text: str) -> str:
    return next((line.strip() for line in text.splitlines() if line.strip()), "no output")


def check_tag(version: str, *, repo: Path | None, allowed_signers: Path | None, cwd: Path | None = None) -> dict[str, Any]:
    tag = f"v{version}"
    if shutil.which("git") is None:
        return _check("tag", tag, NOT_CHECKED, "install git to check the signed release tag")
    base = repo if repo is not None else (cwd or Path.cwd())
    try:
        top = _git(base, "rev-parse", "--show-toplevel")
    except (OSError, subprocess.TimeoutExpired) as exc:
        return _check("tag", tag, NOT_CHECKED, f"git did not run: {exc}")
    if top.returncode != 0:
        detail = ("the --repo folder is not a git checkout" if repo is not None
                  else "not run inside a git checkout of Auditex; run from a clone or pass --repo")
        return _check("tag", tag, NOT_CHECKED, detail)
    checkout = Path(top.stdout.strip())
    ref = f"refs/tags/{tag}"
    kind = _git(checkout, "cat-file", "-t", ref)
    if kind.returncode != 0:
        return _check("tag", tag, NOT_CHECKED, f"tag {tag} is not in this checkout; git fetch --tags")
    if kind.stdout.strip() != "tag":
        return _check("tag", tag, MISMATCH, f"{tag} is a lightweight tag; release tags are annotated and signed")
    commit = _git(checkout, "rev-parse", f"{ref}^{{commit}}").stdout.strip()
    body = _git(checkout, "cat-file", "tag", ref).stdout
    if "-----BEGIN SSH SIGNATURE-----" not in body:
        signed = "-----BEGIN PGP SIGNATURE-----" in body
        return _check("tag", tag, MISMATCH, f"{tag} is {'OpenPGP-signed' if signed else 'not signed'}; release tags "
                      "are signed with the Auditex SSH release key", commit=commit)
    if shutil.which("ssh-keygen") is None:
        return _check("tag", tag, NOT_CHECKED, "install OpenSSH (ssh-keygen) to check the SSH tag signature", commit=commit)
    with tempfile.TemporaryDirectory(prefix="auditex-verify-") as scratch:
        # git runs in the checkout (-C), so a relative allowed-signers path is made absolute first.
        signers = allowed_signers.resolve() if allowed_signers is not None else None
        if signers is None:
            signers = Path(scratch) / "allowed_signers"
            signers.write_text("".join(f'{principal} namespaces="git" {key}\n' for principal, key in RELEASE_SIGNERS),
                               encoding="ascii")
        extra = ("-c", "gpg.ssh.program=ssh-keygen", "-c", f"gpg.ssh.allowedSignersFile={signers}")
        try:
            result = _git(checkout, "verify-tag", "--raw", ref, extra=extra)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return _check("tag", tag, NOT_CHECKED, f"git verify-tag did not run: {exc}", commit=commit)
    output = result.stdout + result.stderr
    good = re.search(r'Good "git" signature (?:for (?P<principal>.+?) )?with (?P<type>\S+) key (?P<key>SHA256:\S+)', output)
    trust = "the Auditex release key" if allowed_signers is None else "the --allowed-signers file"
    if result.returncode == 0 and good and good.group("principal"):
        return _check("tag", tag, VERIFIED, f"signed by {good.group('principal')} ({good.group('key')}), trusted by {trust}",
                      signer=good.group("principal"), key=good.group("key"), commit=commit)
    if good and "No principal matched" in output:
        return _check("tag", tag, MISMATCH, f"signed by key {good.group('key')}, which is not in {trust}",
                      key=good.group("key"), commit=commit)
    if "verification failed" in output.lower() or "could not verify signature" in output.lower():
        return _check("tag", tag, MISMATCH, f"the signature on {tag} does not match the tag", commit=commit)
    return _check("tag", tag, NOT_CHECKED, f"git verify-tag: {_first_line(output)}", commit=commit)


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
    ref = f"refs/tags/v{version}"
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
    except (UnicodeDecodeError, json.JSONDecodeError):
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
    return PARTIAL, f"file name, digest, signature and publisher identity match; {_FULL_CHECK_HINT}", info


def _trusted_publisher_policy(repository: str, version: str) -> Any:
    """The sigstore-python policy for this project's Trusted Publisher at ``refs/tags/v<version>``.

    Stricter than pypi-attestations' own GitHub publisher policy, which pins neither the ref nor the environment.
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


def _fetch_provenance(filename: str, version: str) -> tuple[Any | None, str]:
    """One GET of public PEP 740 provenance from PyPI; only the file name and version are sent. No redirects."""
    import requests

    url = PYPI_INTEGRITY_URL.format(project=PROJECT, version=urllib.parse.quote(version, safe=""),
                                    filename=urllib.parse.quote(filename, safe=""))
    headers = {"Accept": PYPI_INTEGRITY_ACCEPT, "User-Agent": f"{PROJECT}-verify"}
    try:
        with requests.get(url, headers=headers, timeout=_FETCH_TIMEOUT, stream=True, allow_redirects=False) as response:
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
    except (UnicodeDecodeError, json.JSONDecodeError):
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


def overall_exit(checks: list[dict[str, Any]], artefacts: list[str], required: Iterable[str]) -> int:
    if any(row["status"] == MISMATCH for row in checks):
        return EXIT_MISMATCH
    core = {row["subject"]: row["status"] for row in checks if row["check"] == "sha256"}
    if not artefacts or any(core.get(name) != VERIFIED for name in artefacts):
        return EXIT_NOT_CHECKED
    for kind in required:
        rows = [row for row in checks if row["check"] == kind]
        if not rows or any(row["status"] != VERIFIED for row in rows):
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
    digests: dict[str, str] = {}
    for path in artefacts:
        digests[path.name] = sha256_file(path)
        checks.append(_hash_check("sha256", path, digests[path.name], sums_map, sums_note))
    versions = {release_version(path.name) or "" for path in artefacts}
    sbom_paths = [Path(sbom)] if sbom is not None else _find_sboms(folder)
    for path in sbom_paths:
        checks.append(check_sbom(path, sums_map, sums_note, versions))
    if not sbom_paths:
        checks.append(_check("sbom", "-", NOT_CHECKED, "no CycloneDX SBOM next to the files; pass --sbom"))
    for version in sorted(versions):
        checks.append(check_tag(version, repo=Path(repo) if repo is not None else None,
                                allowed_signers=Path(allowed_signers) if allowed_signers is not None else None))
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
        "required": required,
        "checks": checks,
    }


_LABEL = {VERIFIED: "verified", PARTIAL: "partial", MISMATCH: "MISMATCH", NOT_CHECKED: "not checked"}


def render_text(payload: dict[str, Any]) -> str:
    headline = {VERIFIED: "VERIFIED", MISMATCH: "MISMATCH", NOT_CHECKED: "COULD NOT CHECK"}[payload["status"]]
    lines = [f"auditex verify: {headline} (exit {payload['exit_code']})"]
    width = max((len(row["subject"]) for row in payload["checks"]), default=0)
    for row in payload["checks"]:
        lines.append(f"  {row['check']:<12} {row['subject']:<{width}}  {_LABEL[row['status']]:<11}  {row['detail']}")
    return "\n".join(lines) + "\n"
