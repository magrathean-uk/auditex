"""M18-T03a: an offline sample key that names no collector is refused before any bundle is written.

An unknown top-level key whose section failed became a finding of a collector the contract does not know, so the
replay wrote a bundle that failed its own validation (unknown_finding_collector). The sample is now refused with exit
code 2 and a clear error, nothing is written, and the error never echoes a key that is not a plain collector-style name.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

import pytest

from auditex import cli as product_cli
from azure_tenant_audit import cli as engine_cli
from azure_tenant_audit.contracts import known_finding_collectors

FAILED_SECTION = {"things": {"error_class": "permission_denied", "error": "denied", "value": []}}


def _run_m365(tmp_path: Path, sample: dict[str, Any]) -> tuple[int, Path]:
    path = tmp_path / "sample.json"
    path.write_text(json.dumps(sample), encoding="utf-8")
    out = tmp_path / "out"
    code = engine_cli.main(
        ["--offline", "--sample", str(path), "--tenant-name", "acme", "--run-name", "r", "--out", str(out)]
    )
    return code, out


def _run_google(tmp_path: Path, sample: dict[str, Any]) -> tuple[int, Path]:
    path = tmp_path / "sample.json"
    path.write_text(json.dumps(sample), encoding="utf-8")
    out = tmp_path / "out"
    code = product_cli.main(
        ["google", "run", "--offline", "--domain", "example.com", "--sample", str(path), "--tenant-name", "acme",
         "--run-name", "r", "--out", str(out)]
    )
    return code, out


def _nothing_written(out: Path) -> bool:
    return not out.exists() or not any(out.iterdir())


def test_m365_sample_with_an_unknown_collector_key_is_refused_and_nothing_is_written(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.ERROR)

    code, out = _run_m365(tmp_path, {"identity": {"users": {"value": []}}, "cross_tenant_access_dup": FAILED_SECTION})

    assert code == 2
    assert _nothing_written(out)
    assert "name no collector: cross_tenant_access_dup" in caplog.text


def test_m365_sample_with_only_known_collector_keys_still_replays(tmp_path: Path) -> None:
    code, out = _run_m365(tmp_path, {"identity": {"users": {"value": []}}})

    assert code in (0, 1)
    assert json.loads((out / "acme-r" / "validation.json").read_text(encoding="utf-8"))["valid"] is True


def test_google_sample_with_an_unknown_collector_key_is_refused_and_nothing_is_written(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.ERROR)

    code, out = _run_google(tmp_path, {"google_directory": {"users": {"value": []}}, "google_zz": FAILED_SECTION})

    assert code == 2
    assert _nothing_written(out)
    assert "name no collector: google_zz" in caplog.text


def test_unknown_key_that_is_not_a_plain_name_is_counted_never_echoed(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.ERROR)
    odd_key = "tenant C01a2b3c4d \u00e9 /home/someone"

    code, out = _run_google(tmp_path, {"google_directory": {"users": {"value": []}}, odd_key: FAILED_SECTION})

    assert code == 2
    assert _nothing_written(out)
    assert "1 other" in caplog.text
    assert "C01a2b3c4d" not in caplog.text and "someone" not in caplog.text


def test_the_refusal_accepts_exactly_the_collectors_the_bundle_validation_accepts() -> None:
    known = known_finding_collectors()

    assert known is not None
    assert {"identity", "cross_tenant_access", "google_directory", "response", "toolchain", "windows365"} <= known
    assert "cross_tenant_access_dup" not in known and "google_zz" not in known
