"""Offline replays reserve their output before writing any run files."""

from pathlib import Path

import pytest

from auditex.cli import main


@pytest.mark.parametrize("provider", ["m365", "google"])
def test_offline_replay_refuses_an_existing_run(tmp_path: Path, capsys, provider: str) -> None:
    examples = Path(__file__).resolve().parents[1] / "examples"
    if provider == "m365":
        command = ["run", "--sample", str(examples / "sample_audit_bundle" / "sample_result.json")]
    else:
        command = ["google", "run", "--sample", str(examples / "google_workspace_sample.json"), "--domain", "example.com"]
    argv = [*command, "--offline", "--as-of", "2026-11-11", "--tenant-name", "fixture", "--run-name", "same",
            "--out", str(tmp_path)]
    assert main(argv) == 0
    run = tmp_path / "fixture-same"
    before = {path.relative_to(run): path.read_bytes() for path in run.rglob("*") if path.is_file()}
    assert Path("bundle-hashes.json") in before
    capsys.readouterr()

    assert main(argv) == 2
    assert "Choose a different --run-name or --out" in capsys.readouterr().err
    after = {path.relative_to(run): path.read_bytes() for path in run.rglob("*") if path.is_file()}
    assert after == before
