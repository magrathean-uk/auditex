"""scripts/generate-release-sbom.py: the CycloneDX SBOMs and SHA256SUMS make dist writes beside the wheel and sdist."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import tarfile
import zipfile
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "generate-release-sbom.py"
spec = importlib.util.spec_from_file_location("generate_release_sbom", SCRIPT)
sbom = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sbom)

METADATA = """Metadata-Version: 2.4
Name: auditex
Version: 9.8.7
Summary: Read-only tenant audit
Author-email: MAGRATHEAN UK LTD <contact+auditex@magrathean.uk>
License-Expression: Apache-2.0
Project-URL: Homepage, https://magrathean.uk/solutions/auditex/
Project-URL: Repository, https://github.com/magrathean-uk/auditex
Requires-Python: >=3.11
Requires-Dist: requests<3,>=2.34.2
Requires-Dist: cryptography>=42
Provides-Extra: google
Requires-Dist: google-auth<3,>=2.58.1; extra == "google"
Requires-Dist: Some_Pkg[cli]~=1.4.5; extra == "google"
Provides-Extra: test
Requires-Dist: setuptools==84.2.1; extra == "test"

Long description is ignored.
"""


def _wheel(directory: Path, metadata: str = METADATA) -> Path:
    path = directory / "auditex-9.8.7-py3-none-any.whl"
    with zipfile.ZipFile(path, "w") as wheel:
        wheel.writestr("auditex/__init__.py", "")
        wheel.writestr("auditex-9.8.7.dist-info/METADATA", metadata)
    return path


def _sdist(directory: Path, metadata: str = METADATA) -> Path:
    path = directory / "auditex-9.8.7.tar.gz"
    with tarfile.open(path, "w:gz") as sdist:
        for name in ("auditex-9.8.7/PKG-INFO", "auditex-9.8.7/src/auditex.egg-info/PKG-INFO"):
            data = metadata.encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            sdist.addfile(info, io.BytesIO(data))
    return path


def _release(tmp_path: Path) -> Path:
    out = tmp_path / "dist"
    out.mkdir()
    _wheel(out)
    _sdist(out)
    return out


def test_writes_an_sbom_per_artefact_and_sums_over_all_four(tmp_path: Path) -> None:
    out = _release(tmp_path)
    assert sbom.main([str(out), "1765000000", "a" * 40]) == 0

    names = sorted(p.name for p in out.iterdir())
    assert names == ["SHA256SUMS", "auditex-9.8.7-py3-none-any.whl", "auditex-9.8.7-py3-none-any.whl.cdx.json",
                     "auditex-9.8.7.tar.gz", "auditex-9.8.7.tar.gz.cdx.json"]
    lines = (out / "SHA256SUMS").read_text(encoding="ascii").splitlines()
    assert [line.split("  ", 1)[1] for line in lines] == [n for n in names if n != "SHA256SUMS"]
    for line in lines:
        value, name = line.split("  ", 1)
        assert value == hashlib.sha256((out / name).read_bytes()).hexdigest()

    for artefact in ("auditex-9.8.7-py3-none-any.whl", "auditex-9.8.7.tar.gz"):
        doc = json.loads((out / f"{artefact}.cdx.json").read_text(encoding="ascii"))
        assert (doc["bomFormat"], doc["specVersion"], doc["version"]) == ("CycloneDX", "1.6", 1)
        assert doc["metadata"]["timestamp"] == "2025-12-06T05:46:40Z"
        main = doc["metadata"]["component"]
        assert main["purl"] == main["bom-ref"] == f"pkg:pypi/auditex@9.8.7?file_name={artefact}"
        assert main["hashes"] == [{"alg": "SHA-256", "content": hashlib.sha256((out / artefact).read_bytes()).hexdigest()}]
        assert main["licenses"] == [{"expression": "Apache-2.0"}]
        assert main["supplier"] == {"name": "MAGRATHEAN UK LTD"}
        assert {"name": "auditex:git-commit", "value": "a" * 40} in main["properties"]
        assert {r["type"] for r in main["externalReferences"]} == {"website", "vcs", "distribution"}
        rows = {c["name"]: c for c in doc["components"]}
        assert set(rows) == {"requests", "cryptography", "google-auth", "some-pkg", "setuptools"}
        props = {name: {p["name"]: p["value"] for p in row["properties"]} for name, row in rows.items()}
        assert props["requests"]["auditex:version-range"] == "vers:pypi/>=2.34.2|<3"
        assert props["some-pkg"]["auditex:version-range"] == "vers:pypi/>=1.4.5|<1.5"
        assert props["some-pkg"]["auditex:requested-extras"] == "cli"
        assert props["setuptools"]["auditex:version-range"] == "vers:pypi/84.2.1"
        assert (rows["requests"]["scope"], rows["google-auth"]["scope"]) == ("required", "optional")
        assert props["google-auth"]["auditex:extra"] == "google"
        assert all("version" not in row for row in rows.values())
        assert doc["dependencies"][0] == {"ref": main["bom-ref"], "dependsOn": [c["bom-ref"] for c in doc["components"]]}


def test_the_same_artefacts_always_give_the_same_bytes(tmp_path: Path) -> None:
    out = _release(tmp_path)
    assert sbom.main([str(out), "1700000000"]) == 0
    first = {p.name: p.read_bytes() for p in out.iterdir()}
    assert sbom.main([str(out), "1700000000"]) == 0
    assert {p.name: p.read_bytes() for p in out.iterdir()} == first
    serials = {json.loads(first[n])["serialNumber"] for n in first if n.endswith(".cdx.json")}
    assert len(serials) == 2 and all(s.startswith("urn:uuid:") for s in serials)


def test_refuses_a_folder_without_exactly_one_wheel_and_one_sdist(tmp_path: Path, capsys) -> None:
    out = _release(tmp_path)
    (out / "auditex-9.8.6-py3-none-any.whl").write_bytes(b"old")
    assert sbom.main([str(out), "1"]) == 1
    assert "exactly one auditex wheel and one sdist" in capsys.readouterr().err
    assert not (out / "SHA256SUMS").exists()


def test_refuses_a_marker_it_cannot_describe(tmp_path: Path, capsys) -> None:
    out = tmp_path / "dist"
    out.mkdir()
    odd = METADATA.replace('extra == "test"', 'python_version < "3.12"')
    _wheel(out, odd)
    _sdist(out, odd)
    assert sbom.main([str(out), "1"]) == 1
    assert "unsupported environment marker" in capsys.readouterr().err


@pytest.mark.parametrize(("spec", "expected"), [
    ("", "vers:pypi/*"),
    ("<2,>=1.30.0", "vers:pypi/>=1.30.0|<2"),
    ("(>=4.18,<5)", "vers:pypi/>=4.18|<5"),
    ("==0.3.36", "vers:pypi/0.3.36"),
    ("~=2.2", "vers:pypi/>=2.2|<3"),
    ("!=1.5,>=1", "vers:pypi/>=1|!=1.5"),
])
def test_version_ranges_become_vers_strings(spec: str, expected: str) -> None:
    assert sbom.vers_range(spec) == expected


@pytest.mark.parametrize("spec", ["==1.*", ">=1.0rc1", "===1.0", "~=3", ">=1,<1.0"])
def test_version_ranges_it_cannot_express_are_refused(spec: str) -> None:
    with pytest.raises(sbom.SbomError):
        sbom.vers_range(spec)


def test_usage_and_commit_are_checked(tmp_path: Path) -> None:
    out = _release(tmp_path)
    assert sbom.main([str(out)]) == 2
    assert sbom.main([str(out), "soon"]) == 2
    assert sbom.main([str(out), "1", "HEAD"]) == 2
