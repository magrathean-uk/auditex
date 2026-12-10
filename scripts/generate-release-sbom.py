#!/usr/bin/env python3
"""Write a CycloneDX 1.6 SBOM for the wheel and the sdist that `make dist` built, then SHA256SUMS over all four.

Usage: generate-release-sbom.py DIR EPOCH [COMMIT]

DIR must hold exactly one auditex wheel and one auditex sdist. For each artefact the SBOM
(`<artefact>.cdx.json`) describes the package as that artefact declares it: its own core metadata (the wheel's
METADATA, the sdist's PKG-INFO), its SHA-256 and every Requires-Dist as a component with the declared version
range (a `vers:pypi/` string in its properties). Nothing is resolved or installed: an installer picks the actual dependency versions, so the SBOM
records the ranges the package admits, not a lock. The timestamp comes from EPOCH (SOURCE_DATE_EPOCH) and the serial
number from the artefact digest, so the same artefact always gives the same SBOM bytes. SHA256SUMS lists the wheel,
the sdist and both SBOMs in `sha256sum -c` form, sorted by name. Standard library only.
"""

from __future__ import annotations

import email.message
import email.parser
import hashlib
import json
import re
import sys
import tarfile
import uuid
import zipfile
from datetime import UTC, datetime
from pathlib import Path

SPEC_VERSION = "1.6"
SBOM_SUFFIX = ".cdx.json"
SUMS_NAME = "SHA256SUMS"
# The serial-number namespace: uuid5 over the artefact digest, so a rebuild of the same bytes reuses the serial.
SERIAL_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "https://github.com/magrathean-uk/auditex#release-sbom")
URL_TYPES = {
    "homepage": "website",
    "repository": "vcs",
    "issues": "issue-tracker",
    "changelog": "release-notes",
    "documentation": "documentation",
}
_REQUIREMENT = re.compile(
    r"^(?P<name>[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*"
    r"(?:\[(?P<extras>[^\]]*)\])?\s*"
    r"(?P<spec>\(?[^;()]*\)?)\s*"
    r"(?:;\s*(?P<marker>.+))?$"
)
_EXTRA_MARKER = re.compile(r'^extra\s*==\s*"(?P<extra>[A-Za-z0-9._-]+)"$')
_SPECIFIER = re.compile(r"^(?P<op>~=|==|!=|<=|>=|<|>)\s*(?P<version>[0-9]+(?:\.[0-9]+)*)$")


class SbomError(ValueError):
    """The artefacts or their metadata are not what the generator can describe faithfully."""


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def normalise_name(name: str) -> str:
    """PEP 503 normalised project name, which is also the purl name for PyPI."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _version_key(version: str) -> tuple[int, ...]:
    parts = [int(part) for part in version.split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def vers_range(spec: str) -> str:
    """Translate a PEP 440 specifier set of plain release versions into a `vers:pypi/` range string."""
    spec = spec.strip().removeprefix("(").removesuffix(")").strip()
    if not spec:
        return "vers:pypi/*"
    constraints: list[tuple[str, str]] = []
    for clause in spec.split(","):
        match = _SPECIFIER.match(clause.strip())
        if not match:
            raise SbomError(f"unsupported version specifier {clause.strip()!r} in {spec!r}")
        op, version = match["op"], match["version"]
        if op == "~=":
            parts = version.split(".")
            if len(parts) < 2:
                raise SbomError(f"~= needs at least two release segments: {clause.strip()!r}")
            upper = parts[:-1]
            upper[-1] = str(int(upper[-1]) + 1)
            constraints += [(">=", version), ("<", ".".join(upper))]
        else:
            constraints.append(("" if op == "==" else op, version))
    keys = [_version_key(version) for _, version in constraints]
    if len(set(keys)) != len(keys):
        raise SbomError(f"a version appears twice in {spec!r}")
    ordered = sorted(constraints, key=lambda item: _version_key(item[1]))
    return "vers:pypi/" + "|".join(op + version for op, version in ordered)


def parse_requirement(line: str) -> dict[str, str | None]:
    """Split one Requires-Dist value into name, extras, version range and the extra that gates it (if any)."""
    match = _REQUIREMENT.match(line.strip())
    if not match:
        raise SbomError(f"cannot parse Requires-Dist {line!r}")
    marker = (match["marker"] or "").strip()
    extra = None
    if marker:
        gated = _EXTRA_MARKER.match(marker)
        if not gated:
            raise SbomError(f"unsupported environment marker {marker!r} in Requires-Dist {line!r}")
        extra = gated["extra"]
    return {
        "name": match["name"],
        "extras": ",".join(sorted(e.strip() for e in (match["extras"] or "").split(",") if e.strip())) or None,
        "range": vers_range(match["spec"] or ""),
        "requirement": line.strip(),
        "extra": extra,
    }


def read_metadata(artefact: Path) -> email.message.Message:
    """The core metadata the artefact itself carries: the wheel's METADATA or the sdist's top-level PKG-INFO."""
    if artefact.name.endswith(".whl"):
        with zipfile.ZipFile(artefact) as wheel:
            names = [n for n in wheel.namelist() if re.fullmatch(r"[^/]+\.dist-info/METADATA", n)]
            if len(names) != 1:
                raise SbomError(f"{artefact.name}: expected one .dist-info/METADATA, found {len(names)}")
            text = wheel.read(names[0]).decode("utf-8")
    else:
        with tarfile.open(artefact, "r:gz") as sdist:
            members = [m for m in sdist.getmembers() if m.isfile() and re.fullmatch(r"[^/]+/PKG-INFO", m.name)]
            if len(members) != 1:
                raise SbomError(f"{artefact.name}: expected one top-level PKG-INFO, found {len(members)}")
            stream = sdist.extractfile(members[0])
            assert stream is not None
            text = stream.read().decode("utf-8")
    return email.parser.Parser().parsestr(text, headersonly=True)


def build_sbom(artefact: Path, epoch: int, commit: str | None = None) -> dict:
    meta = read_metadata(artefact)
    name, version = meta["Name"], meta["Version"]
    if not name or not version:
        raise SbomError(f"{artefact.name}: metadata has no Name or Version")
    digest = sha256(artefact)
    purl_name = normalise_name(name)
    main_ref = f"pkg:pypi/{purl_name}@{version}?file_name={artefact.name}"
    references = []
    for value in meta.get_all("Project-URL") or []:
        label, _, url = value.partition(",")
        references.append({"type": URL_TYPES.get(label.strip().lower(), "other"), "url": url.strip(),
                           "comment": label.strip()})
    references.append({"type": "distribution", "url": f"https://pypi.org/project/{purl_name}/{version}/"})
    author = (meta["Author-email"] or meta["Author"] or "").split("<", 1)[0].strip().strip('"')
    component: dict = {
        "type": "application",
        "bom-ref": main_ref,
        "name": name,
        "version": version,
    }
    if author:
        component["supplier"] = {"name": author}
    if meta["Summary"]:
        component["description"] = meta["Summary"]
    licence = meta["License-Expression"]
    if licence:
        component["licenses"] = [{"expression": licence}]
    component["hashes"] = [{"alg": "SHA-256", "content": digest}]
    component["purl"] = main_ref
    component["externalReferences"] = references
    properties = [{"name": "auditex:artefact", "value": artefact.name}]
    if meta["Requires-Python"]:
        properties.append({"name": "auditex:requires-python", "value": meta["Requires-Python"]})
    if commit:
        properties.append({"name": "auditex:git-commit", "value": commit})
    component["properties"] = properties

    components = []
    seen: set[str] = set()
    for line in meta.get_all("Requires-Dist") or []:
        req = parse_requirement(line)
        dep_name = normalise_name(str(req["name"]))
        ref = f"requirement:{req['extra'] or 'base'}:{dep_name}"
        if ref in seen:
            raise SbomError(f"{artefact.name}: {dep_name} is required twice for {req['extra'] or 'the base install'}")
        seen.add(ref)
        # CycloneDX 1.6 has no field for an unresolved range (isExternal and versionRange arrive in 1.7), so the
        # declared range rides in properties and the component carries no version.
        props = [{"name": "auditex:requirement", "value": str(req["requirement"])},
                 {"name": "auditex:version-range", "value": str(req["range"])}]
        if req["extra"]:
            props.append({"name": "auditex:extra", "value": str(req["extra"])})
        if req["extras"]:
            props.append({"name": "auditex:requested-extras", "value": str(req["extras"])})
        components.append({
            "type": "library",
            "bom-ref": ref,
            "name": dep_name,
            "scope": "optional" if req["extra"] else "required",
            "purl": f"pkg:pypi/{dep_name}",
            "properties": props,
        })
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": f"urn:uuid:{uuid.uuid5(SERIAL_NAMESPACE, digest)}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.fromtimestamp(epoch, UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "lifecycles": [{"phase": "build"}],
            "tools": {"components": [{"type": "application", "name": "auditex generate-release-sbom",
                                      "version": version}]},
            "component": component,
        },
        "components": components,
        "dependencies": [{"ref": main_ref, "dependsOn": [c["bom-ref"] for c in components]}]
        + [{"ref": c["bom-ref"]} for c in components],
    }


def artefacts(directory: Path) -> tuple[Path, Path]:
    wheels = sorted(directory.glob("auditex-*.whl"))
    sdists = sorted(directory.glob("auditex-*.tar.gz"))
    if len(wheels) != 1 or len(sdists) != 1:
        raise SbomError(f"expected exactly one auditex wheel and one sdist in {directory}, "
                        f"found {len(wheels)} and {len(sdists)}")
    return wheels[0], sdists[0]


def write_release_files(directory: Path, epoch: int, commit: str | None = None) -> list[Path]:
    """Write both SBOMs and SHA256SUMS into `directory`; return every file SHA256SUMS lists."""
    wheel, sdist = artefacts(directory)
    listed = [wheel, sdist]
    for artefact in (wheel, sdist):
        sbom = artefact.with_name(artefact.name + SBOM_SUFFIX)
        sbom.write_text(json.dumps(build_sbom(artefact, epoch, commit), indent=2) + "\n", encoding="ascii")
        listed.append(sbom)
    listed.sort(key=lambda p: p.name)
    sums = "".join(f"{sha256(path)}  {path.name}\n" for path in listed)
    (directory / SUMS_NAME).write_text(sums, encoding="ascii")
    return listed


def main(argv: list[str]) -> int:
    if len(argv) not in (2, 3) or not argv[1].isdigit():
        print("usage: generate-release-sbom.py DIR EPOCH [COMMIT]", file=sys.stderr)
        return 2
    commit = argv[2] if len(argv) == 3 else None
    if commit is not None and not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", commit):
        print(f"generate-release-sbom.py: COMMIT must be a full hex object id, got {commit!r}", file=sys.stderr)
        return 2
    try:
        for path in write_release_files(Path(argv[0]), int(argv[1]), commit):
            print(f"{path.name} sha256={sha256(path)}")
    except SbomError as error:
        print(f"generate-release-sbom.py: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
