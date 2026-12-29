"""M18-T03a: an offline sample key that names no collector is ignored, so the bundle still validates.

An unknown top-level key whose section failed became a finding of a collector the contract does not know, so the
replay wrote a bundle that failed its own validation (unknown_finding_collector). The key is now ignored for
collection and findings: no row, no finding, and the bundle validates.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from auditex import cli as product_cli
from azure_tenant_audit import cli as engine_cli
from azure_tenant_audit.contracts import known_finding_collectors
from azure_tenant_audit.offline_replay import replayed_sample_keys

FAILED_SECTION = {"things": {"error_class": "permission_denied", "error": "denied", "value": []}}


def _run_m365(tmp_path: Path, sample: dict[str, Any]) -> tuple[int, Path]:
    path = tmp_path / "sample.json"
    path.write_text(json.dumps(sample), encoding="utf-8")
    out = tmp_path / "out"
    code = engine_cli.main(
        ["--offline", "--sample", str(path), "--tenant-name", "acme", "--run-name", "r", "--out", str(out)]
    )
    return code, out / "acme-r"


def _run_google(tmp_path: Path, sample: dict[str, Any]) -> tuple[int, Path]:
    path = tmp_path / "sample.json"
    path.write_text(json.dumps(sample), encoding="utf-8")
    out = tmp_path / "out"
    code = product_cli.main(
        ["google", "run", "--offline", "--domain", "example.com", "--sample", str(path), "--tenant-name", "acme",
         "--run-name", "r", "--out", str(out)]
    )
    return code, out / "acme-r"


def _validation(run: Path) -> dict[str, Any]:
    return json.loads((run / "validation.json").read_text(encoding="utf-8"))


def _finding_collectors(run: Path) -> set[str]:
    path = run / "findings" / "findings.json"
    if not path.exists():
        return set()
    data = json.loads(path.read_text(encoding="utf-8"))
    rows = data["findings"] if isinstance(data, dict) else data
    return {row["collector"] for row in rows}


def test_m365_sample_with_an_unknown_collector_key_replays_and_the_bundle_validates(tmp_path: Path) -> None:
    code, run = _run_m365(
        tmp_path, {"identity": {"users": {"value": []}}, "cross_tenant_access_dup": FAILED_SECTION}
    )

    assert code in (0, 1)
    validation = _validation(run)
    assert validation["valid"] is True
    assert not [i for i in validation.get("issues", []) if i.get("code") == "unknown_finding_collector"]
    assert "cross_tenant_access_dup" not in _finding_collectors(run)
    summary = (run / "summary.json").read_text(encoding="utf-8")
    assert "cross_tenant_access_dup" not in summary
    sample_copy = json.loads((run / "raw" / "sample_input.json").read_text(encoding="utf-8"))
    assert "cross_tenant_access_dup" in sample_copy


def test_m365_sample_with_only_known_collector_keys_still_replays(tmp_path: Path) -> None:
    code, run = _run_m365(tmp_path, {"identity": {"users": {"value": []}}})

    assert code in (0, 1)
    assert _validation(run)["valid"] is True


def test_google_sample_with_an_unknown_collector_key_replays_and_the_bundle_validates(tmp_path: Path) -> None:
    code, run = _run_google(
        tmp_path, {"google_directory": {"users": {"value": []}}, "google_zz": FAILED_SECTION}
    )

    assert code in (0, 1)
    assert _validation(run)["valid"] is True
    assert "google_zz" not in _finding_collectors(run)
    assert not (run / "raw" / "google_zz.json").exists()


def test_unknown_key_that_is_not_a_plain_name_never_reaches_the_google_bundle(tmp_path: Path) -> None:
    odd_key = "tenant C01a2b3c4d \u00e9 /home/someone"

    code, run = _run_google(tmp_path, {"google_directory": {"users": {"value": []}}, odd_key: FAILED_SECTION})

    assert code in (0, 1)
    assert _validation(run)["valid"] is True
    text = "".join(p.read_text(encoding="utf-8", errors="ignore") for p in run.rglob("*.json"))
    assert "C01a2b3c4d" not in text and "someone" not in text


@pytest.mark.parametrize("sample", [{}, {"overall_status": "ok", "summary": {}}], ids=["empty", "another file"])
@pytest.mark.parametrize("replay", [_run_m365, _run_google])
def test_a_sample_with_no_collector_section_is_refused_before_a_run_folder_exists(
    tmp_path: Path, replay: Callable[..., tuple[int, Path]], sample: dict[str, Any]
) -> None:
    code, run = replay(tmp_path, sample)

    assert code == 2 and not run.exists()


def test_replayed_sample_keys_keeps_only_known_collectors_in_sample_order() -> None:
    sample = {"zz_unknown": {}, "licensing": {}, "google_policies": {}, "_fixture_provenance": {},
              "google_directory": {}, 7: {}, "identity": {}}

    assert replayed_sample_keys(sample, {"_fixture_provenance"}) == ["licensing", "identity"]
    assert replayed_sample_keys(sample, {"_fixture_provenance"}, platform="google_workspace") == ["google_policies", "google_directory"]


@pytest.mark.parametrize(("replay", "sample", "other_command"), [
    (_run_google, {"identity": {"users": {"value": []}}}, "auditex run --offline"),
    (_run_m365, {"google_directory": {"users": {"value": []}}}, "auditex google run --offline"),
    (_run_google, {}, None),
    (_run_m365, {"_fixture_provenance": {"scenario": "synthetic"}}, None),
])
def test_a_sample_without_a_collector_of_the_provider_is_refused_and_writes_nothing(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, replay: Any, sample: dict[str, Any], other_command: str | None,
) -> None:
    code, run = replay(tmp_path, sample)

    assert code == 2
    assert not run.exists()
    assert "nothing to replay" in caplog.text
    assert ("replay it with" in caplog.text) is (other_command is not None)
    if other_command is not None:
        assert other_command in caplog.text


def test_the_replayed_set_is_the_set_the_bundle_validation_accepts() -> None:
    known = known_finding_collectors()

    assert known is not None
    assert {"identity", "cross_tenant_access", "google_directory", "response", "toolchain", "windows365"} <= known
    assert "cross_tenant_access_dup" not in known and "google_zz" not in known
