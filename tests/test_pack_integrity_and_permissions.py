"""Customer packs, rendered reports and the explorer: what they read, what they say and how they are written.

Covers symbolic links and unlisted files in a run (integrity, handoff, pack copy), what verify-pack checks
beyond its own manifest (the copied bundle-hashes.json, extra files, expected digests, paths), the transport
ledger and the read-only wording in every renderer, and file modes under a permissive umask.
"""
from __future__ import annotations

import errno
import hashlib
import json
import os
import re
import shutil
import stat
from pathlib import Path
from typing import Any

import pytest

from auditex import cli as auditex_cli
from auditex.explorer import write_explorer
from auditex.report_ledgers import _scope_risk_limitation
from auditex.report_pack import _copy_source_artifact
from auditex.reporting import (
    BundleIntegrityError,
    PackOutputError,
    enterprise_handoff,
    render_api_call_inventory_markdown,
    render_enterprise_handoff_markdown,
    render_report,
    verify_enterprise_handoff_pack,
    write_enterprise_handoff_pack,
)
from azure_tenant_audit.api_inventory import with_observed_ledger
from azure_tenant_audit.bundle_integrity import BUNDLE_HASHES_PATH, verify_bundle_hashes
from azure_tenant_audit.cli import run_offline
from azure_tenant_audit.data_handling import (
    build_data_handling_summary,
    classify_auth_scope,
)
from azure_tenant_audit.guarded_io import UnsafeRunFileError
from azure_tenant_audit.private_io import write_private_text

REPO_ROOT = Path(__file__).resolve().parents[1]


def _json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture(scope="module")
def demo_bundle(tmp_path_factory: pytest.TempPathFactory) -> Path:
    root = tmp_path_factory.mktemp("pack-demo")
    rc = run_offline(
        REPO_ROOT / "examples" / "demo_tenant" / "demo_tenant.json", root, "halcyon", "demo",
        auditor_profile="global-reader", plane="inventory",
    )
    assert rc in (0, 1)
    return root / "halcyon-demo"


@pytest.fixture
def bundle(demo_bundle: Path, tmp_path: Path) -> Path:
    """A private copy of the demo bundle that a test may damage."""
    target = tmp_path / "work" / "halcyon-demo"
    shutil.copytree(demo_bundle, target)
    return target


@pytest.fixture(scope="module")
def google_bundle(tmp_path_factory: pytest.TempPathFactory) -> Path:
    from auditex.google_workspace.run import run_google_offline

    root = tmp_path_factory.mktemp("pack-google")
    rc = run_google_offline(
        sample_path=REPO_ROOT / "examples" / "google_workspace_sample.json",
        out=root, tenant_name="acme", run_name="google", domain="example.com", customer_id=None,
    )
    assert rc in (0, 1)
    return root / "acme-google"


@pytest.fixture
def umask_022():
    previous = os.umask(0o022)
    try:
        yield
    finally:
        os.umask(previous)


def _modes(root: Path) -> tuple[dict[str, int], dict[str, int]]:
    dirs = {".": stat.S_IMODE(root.stat().st_mode)}
    files: dict[str, int] = {}
    for current, directories, names in os.walk(root):
        for name in directories:
            path = Path(current) / name
            dirs[str(path.relative_to(root))] = stat.S_IMODE(path.stat().st_mode)
        for name in names:
            path = Path(current) / name
            files[str(path.relative_to(root))] = stat.S_IMODE(path.lstat().st_mode)
    return dirs, files


# --- links and unlisted files in a run (finding: unlisted and symlinked files read while integrity says verified) ----------


def test_a_symlink_to_a_file_outside_the_run_is_an_integrity_mismatch(bundle: Path, tmp_path: Path) -> None:
    outside = tmp_path / "outside.json"
    outside.write_text('{"trust_level": "trusted_complete"}', encoding="utf-8")
    (bundle / "live-readiness.json").symlink_to(outside)

    result = verify_bundle_hashes(bundle)

    assert result["status"] == "mismatch"
    assert result["symlinks"] == ["live-readiness.json"] and result["symlink_count"] == 1
    # A link is not an ordinary unlisted file: it is never hashed, never followed, and always a failure.
    assert result["unlisted"] == []


def test_a_symlinked_directory_is_an_integrity_mismatch(bundle: Path, tmp_path: Path) -> None:
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (bundle / "extra").symlink_to(elsewhere, target_is_directory=True)

    result = verify_bundle_hashes(bundle)

    assert result["status"] == "mismatch" and result["symlinks"] == ["extra"]


def test_a_link_in_a_bundle_without_a_hash_manifest_is_still_a_mismatch(bundle: Path, tmp_path: Path) -> None:
    (bundle / BUNDLE_HASHES_PATH).unlink()
    manifest = _json(bundle / "run-manifest.json")
    manifest["artifacts"].remove(BUNDLE_HASHES_PATH)
    manifest["schema_contract_version"] = "2026-10-20"  # finalized before the hash manifest existed
    (bundle / "run-manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    assert verify_bundle_hashes(bundle)["status"] == "absent"
    outside = tmp_path / "outside.json"
    outside.write_text("{}", encoding="utf-8")
    (bundle / "audit-plan.json").unlink()
    (bundle / "audit-plan.json").symlink_to(outside)

    result = verify_bundle_hashes(bundle)

    assert result["status"] == "mismatch" and result["symlinks"] == ["audit-plan.json"]


def test_a_symlink_makes_the_handoff_and_pack_fail_before_reading(bundle: Path, tmp_path: Path) -> None:
    outside = tmp_path / "outside.json"
    outside.write_text('{"trust_level": "trusted_complete"}', encoding="utf-8")
    (bundle / "live-readiness.json").symlink_to(outside)

    # The linked artifact is a fixed UnsafeRunFileError refusal at admission; it is never read through,
    # so no "unusable" handoff built from the target's content exists. The integrity check still names it.
    integrity = verify_bundle_hashes(bundle)
    assert integrity["status"] == "mismatch" and integrity["symlinks"] == ["live-readiness.json"]
    with pytest.raises(UnsafeRunFileError):
        enterprise_handoff(bundle)
    pack = tmp_path / "pack"
    with pytest.raises((UnsafeRunFileError, BundleIntegrityError)):
        write_enterprise_handoff_pack(bundle, pack)
    assert not pack.exists()
    assert outside.read_text(encoding="utf-8") == '{"trust_level": "trusted_complete"}'
    assert (bundle / "live-readiness.json").is_symlink()


@pytest.mark.parametrize("relative", ["live-readiness.json", "normalized/injected.json", "findings/extra.json", "blockers/extra.json"])
def test_an_unlisted_file_where_the_product_reads_fails_the_check(bundle: Path, tmp_path: Path, relative: str) -> None:
    target = bundle / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text('{"trust_level": "trusted_complete"}', encoding="utf-8")

    result = verify_bundle_hashes(bundle)

    assert result["status"] == "mismatch"
    assert result["unexpected"] == [relative] and result["unexpected_count"] == 1
    assert relative in result["unlisted"]
    handoff = enterprise_handoff(bundle)
    assert handoff["handoff_status"] == "unusable" and handoff["status_reasons"] == ["bundle_integrity_mismatch"]
    assert handoff["integrity"]["unexpected_paths"] == [relative]
    with pytest.raises(BundleIntegrityError) as caught:
        write_enterprise_handoff_pack(bundle, tmp_path / "pack")
    assert caught.value.integrity["unexpected_paths"] == [relative]


@pytest.mark.parametrize(
    "relative",
    [
        "reports/explorer.html", "reports/rendered-report.md", "reports/rendered-report.sarif.json", "reports/api-calls.md",
        "reports/proof-table.json", "reports/ce-plus.json", "reports/ce-plus.html",
    ],
)
def test_a_named_output_written_after_finalization_does_not_fail_the_check(bundle: Path, relative: str) -> None:
    (bundle / relative).write_text("output", encoding="utf-8")

    result = verify_bundle_hashes(bundle)

    assert result["status"] == "verified" and result["unexpected"] == [] and result["unlisted"] == [relative]
    handoff = enterprise_handoff(bundle)
    assert handoff["handoff_status"] != "unusable"
    # The page the tooling writes on request is not a limitation of the run.
    assert not [row for row in handoff["limitations"] if row.get("status") == "unlisted_files"]


def test_an_unlisted_file_outside_the_paths_the_product_reads_is_a_limitation_not_a_failure(bundle: Path) -> None:
    (bundle / "raw").mkdir(exist_ok=True)
    (bundle / "raw" / "operator-note.txt").write_text("note", encoding="utf-8")

    result = verify_bundle_hashes(bundle)
    handoff = enterprise_handoff(bundle)

    assert result["status"] == "verified" and result["unexpected"] == []
    limit = next(row for row in handoff["limitations"] if row.get("status") == "unlisted_files")
    assert limit["paths"] == ["raw/operator-note.txt"]
    assert handoff["handoff_status"] != "unusable"


def test_the_pack_copy_never_follows_a_link_or_copies_a_file_the_manifest_does_not_list(bundle: Path, tmp_path: Path) -> None:
    outside = tmp_path / "outside.json"
    outside.write_text('{"secret": true}', encoding="utf-8")
    (bundle / "live-readiness.json").symlink_to(outside)
    (bundle / "data-handling.json").rename(bundle / "data-handling.moved")
    (bundle / "data-handling.json").symlink_to(bundle / "data-handling.moved")
    listed = {row["path"] for row in _json(bundle / BUNDLE_HASHES_PATH)["artifacts"]}
    root = tmp_path / "copied"

    linked = _copy_source_artifact(bundle, root, "live-readiness.json", "p", listed)
    through_a_link_in_the_run = _copy_source_artifact(bundle, root, "data-handling.json", "p", listed)
    unlisted = _copy_source_artifact(bundle, root, "data-handling.moved", "p", listed)
    plain = _copy_source_artifact(bundle, root, "summary.json", "p", listed)
    missing = _copy_source_artifact(bundle, root, "no-such-file.json", "p", listed)

    assert linked["present"] is False and linked["skipped_reason"] == "symbolic_link"
    assert through_a_link_in_the_run["present"] is False and through_a_link_in_the_run["skipped_reason"] == "symbolic_link"
    assert unlisted["present"] is False and unlisted["skipped_reason"] == "not_in_bundle_hashes"
    # Nothing is copied raw: a JSON artifact is a redacted derivative tied to the run's file by ``source_sha256``.
    listed_hashes = {row["path"]: row["sha256"] for row in _json(bundle / BUNDLE_HASHES_PATH)["artifacts"]}
    assert plain["present"] is True and plain["transformed"] == "customer_pack_redaction"
    assert plain["source_sha256"] == listed_hashes["summary.json"] and plain["sha256"] != plain["source_sha256"]
    assert missing["present"] is False and "skipped_reason" not in missing
    assert sorted(path.name for path in root.rglob("*") if path.is_file()) == ["summary.json"]


# --- verify-pack (findings: copied bundle-hashes.json ignored, extra files ignored, absolute local paths) -----------------


def _write_pack(bundle: Path, tmp_path: Path, name: str = "pack") -> Path:
    pack = tmp_path / name
    write_enterprise_handoff_pack(bundle, pack)
    assert verify_enterprise_handoff_pack(pack)["valid"] is True
    return pack


def _rehash(pack: Path, *relatives: str) -> None:
    """Re-hash pack files the way someone who can write to the whole pack would: manifest, checksums, and the checksums row."""
    manifest_path = pack / "pack-manifest.json"
    manifest = _json(manifest_path)
    rows = {row["path"]: row for row in manifest["generated_files"] if row.get("path")}
    rows.update({row["path"]: row for row in manifest["source_artifacts"] if row.get("path")})
    for relative in relatives:
        rows[relative]["sha256"] = _sha256(pack / relative)
    checksum_lines = []
    for line in (pack / "checksums.sha256").read_text(encoding="utf-8").splitlines():
        digest, path = line.split(None, 1)
        checksum_lines.append(f"{_sha256(pack / path.strip())}  {path.strip()}" if path.strip() in relatives else line)
    (pack / "checksums.sha256").write_text("\n".join(checksum_lines) + "\n", encoding="utf-8")
    rows["checksums.sha256"]["sha256"] = _sha256(pack / "checksums.sha256")
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")


def test_verify_pack_catches_an_edited_source_artifact_that_was_rehashed_with_the_pack(bundle: Path, tmp_path: Path) -> None:
    pack = _write_pack(bundle, tmp_path)
    target = pack / "source-artifacts" / "reports" / "report-pack.json"
    document = _json(target)
    for finding in document.get("findings") or []:
        finding["severity"] = "low"
    document["summary"]["edited"] = True
    target.write_text(json.dumps(document), encoding="utf-8")
    _rehash(pack, "source-artifacts/reports/report-pack.json")
    # The derivative is bound to the run's file by ``source_sha256`` and to the pack by ``checksums.sha256`` only; an
    # editor who also keeps the row's "transformed" claim is caught by the digest supplied out of band (see the next
    # test); one whose row claims the file is the run's own is caught here.
    manifest_path = pack / "pack-manifest.json"
    manifest = _json(manifest_path)
    row = next(row for row in manifest["source_artifacts"] if row.get("source_path") == "reports/report-pack.json")
    row.pop("transformed")
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    result = verify_enterprise_handoff_pack(pack)

    assert result["valid"] is False
    issue = next(item for item in result["issues"] if item["code"] == "source_artifact_bundle_hash_mismatch")
    assert issue["source_path"] == "reports/report-pack.json" and issue["expected"] != issue["actual"]
    assert issue["path"] == "source-artifacts/reports/report-pack.json"


def test_an_edited_derivative_that_keeps_its_transformed_row_is_caught_only_by_the_digest_supplied_separately(
    bundle: Path, tmp_path: Path
) -> None:
    """The honest limit of a redacted derivative: it is bound to the run's file by ``source_sha256`` and to the pack by
    ``checksums.sha256``, so an editor who re-hashes the pack and keeps the row is invisible to ``verify-pack`` unless
    the ``checksums.sha256`` digest was recorded elsewhere (``--expect-checksums-sha256``)."""
    pack = _write_pack(bundle, tmp_path)
    digests = verify_enterprise_handoff_pack(pack)["digests"]
    genuine = digests["checksums_sha256"]
    target = pack / "source-artifacts" / "reports" / "report-pack.json"
    document = _json(target)
    document["summary"]["edited"] = True
    target.write_text(json.dumps(document), encoding="utf-8")
    _rehash(pack, "source-artifacts/reports/report-pack.json")
    unproved = verify_enterprise_handoff_pack(pack, expect_manifest_sha256=digests["bundle_hashes_sha256"])
    assert unproved["valid"] is True and "--expect-checksums-sha256" in unproved["notices"][0]
    result = verify_enterprise_handoff_pack(pack, expect_checksums_sha256=genuine)
    assert result["valid"] is False and "expected_checksums_sha256_mismatch" in {item["code"] for item in result["issues"]}
    assert result["notices"] == []


def test_verify_pack_catches_a_replaced_bundle_hash_manifest(bundle: Path, tmp_path: Path) -> None:
    pack = _write_pack(bundle, tmp_path)
    target = pack / "source-artifacts" / "reports" / "report-pack.json"
    target.write_text(target.read_text(encoding="utf-8").replace('"summary"', '"summary_edited"', 1), encoding="utf-8")
    hashes_path = pack / "source-artifacts" / BUNDLE_HASHES_PATH
    hashes = _json(hashes_path)
    for row in hashes["artifacts"]:
        if row["path"] == "reports/report-pack.json":
            row["sha256"] = _sha256(target)
    hashes_path.write_text(json.dumps(hashes), encoding="utf-8")
    _rehash(pack, "source-artifacts/reports/report-pack.json", f"source-artifacts/{BUNDLE_HASHES_PATH}")

    result = verify_enterprise_handoff_pack(pack)

    codes = {item["code"] for item in result["issues"]}
    assert result["valid"] is False and "bundle_hashes_digest_mismatch" in codes
    assert "source_artifact_bundle_hash_mismatch" not in codes  # the replaced manifest agrees with the edit; its own digest does not


def test_verify_pack_checks_the_digests_supplied_separately(bundle: Path, tmp_path: Path, capsys) -> None:
    pack = _write_pack(bundle, tmp_path)
    digests = verify_enterprise_handoff_pack(pack)["digests"]
    assert digests["bundle_hashes_sha256"] == _sha256(bundle / BUNDLE_HASHES_PATH)
    assert digests["checksums_sha256"] == _sha256(pack / "checksums.sha256")
    assert digests["pack_manifest_sha256"] == _sha256(pack / "pack-manifest.json")

    assert verify_enterprise_handoff_pack(
        pack, expect_manifest_sha256=digests["bundle_hashes_sha256"], expect_checksums_sha256=digests["checksums_sha256"]
    )["valid"] is True
    wrong = verify_enterprise_handoff_pack(pack, expect_manifest_sha256="0" * 64, expect_checksums_sha256="1" * 64)
    assert {item["code"] for item in wrong["issues"]} == {"expected_manifest_sha256_mismatch", "expected_checksums_sha256_mismatch"}

    assert auditex_cli.main(["report", "verify-pack", str(pack), "--expect-manifest-sha256", digests["bundle_hashes_sha256"]]) == 0
    capsys.readouterr()
    assert auditex_cli.main(["report", "verify-pack", str(pack), "--expect-manifest-sha256", "0" * 64]) == 1
    assert "expected_manifest_sha256_mismatch" in capsys.readouterr().out


@pytest.mark.parametrize("value", ["", "abc"])
def test_verify_pack_refuses_an_expected_digest_that_is_not_one(bundle: Path, tmp_path: Path, capsys, value: str) -> None:
    pack = _write_pack(bundle, tmp_path)
    for name in ("expect_manifest_sha256", "expect_checksums_sha256", "expect_pack_manifest_sha256"):
        with pytest.raises(ValueError, match=name):
            verify_enterprise_handoff_pack(pack, **{name: value})
        with pytest.raises(SystemExit) as stopped:
            auditex_cli.main(["report", "verify-pack", str(pack), f"--{name.replace('_', '-')}", value])
        assert stopped.value.code == 2
        assert "expected a 64-character hexadecimal digest" in capsys.readouterr().err


def test_verify_pack_says_which_expected_digests_it_compared(bundle: Path, tmp_path: Path) -> None:
    pack = _write_pack(bundle, tmp_path)
    plain = verify_enterprise_handoff_pack(pack)
    digests = plain["digests"]
    assert plain["expected_digests"] == {}

    result = verify_enterprise_handoff_pack(
        pack, expect_checksums_sha256=digests["checksums_sha256"].upper(), expect_pack_manifest_sha256="0" * 64)

    assert result["expected_digests"] == {
        "checksums_sha256": {"expected": digests["checksums_sha256"], "matched": True},
        "pack_manifest_sha256": {"expected": "0" * 64, "matched": False},
    }
    assert [issue["code"] for issue in result["issues"]] == ["expected_pack_manifest_sha256_mismatch"]


def test_verify_pack_catches_a_listed_extra_file_and_changed_figures_when_the_sent_digests_match(
    bundle: Path, tmp_path: Path
) -> None:
    pack = _write_pack(bundle, tmp_path)
    digests = verify_enterprise_handoff_pack(pack)["digests"]
    manifest_path = pack / "pack-manifest.json"
    genuine = manifest_path.read_text(encoding="utf-8")

    def issues() -> list[dict[str, Any]]:
        return verify_enterprise_handoff_pack(
            pack, expect_manifest_sha256=digests["bundle_hashes_sha256"], expect_checksums_sha256=digests["checksums_sha256"]
        )["issues"]

    for block, value in (("counts", {"findings": 0}), ("quality", {}), ("safety", {"read_only": True}),
                         ("accepted_risks", {"stale_count": 0}), ("permissions", {"missing_permissions": ["x"]})):
        manifest = json.loads(genuine)
        manifest["source"][block] = value
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        assert {issue["code"] for issue in issues()} == {"manifest_source_mismatch"}, block
    manifest = json.loads(genuine)
    manifest["handoff_status"] = "ready" if manifest["handoff_status"] != "ready" else "incomplete"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    assert [(issue["code"], issue["field"]) for issue in issues()] == [("manifest_source_mismatch", "handoff_status")]

    planted = pack / "extra.md"
    planted.write_text("Added after the pack was sent.", encoding="utf-8")
    manifest = json.loads(genuine)
    manifest["generated_files"].append({"path": "extra.md", "name": "extra.md", "sha256": _sha256(planted)})
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    assert [(issue["code"], issue["path"]) for issue in issues()] == [("file_not_in_checksums", "extra.md")]


def test_verify_pack_reads_the_stale_count_from_the_handoff_too(bundle: Path, tmp_path: Path) -> None:
    pack = _write_pack(bundle, tmp_path)
    handoff = _json(pack / "handoff.json")
    handoff["accepted_risks"].update(stale_count=1, stale=[{"id": "f1"}])
    (pack / "handoff.json").write_text(json.dumps(handoff), encoding="utf-8")
    _rehash(pack, "handoff.json")

    codes = {issue["code"] for issue in verify_enterprise_handoff_pack(pack)["issues"]}

    assert {"stale_accepted_risk", "manifest_source_mismatch"} == codes


def test_the_reviewer_summary_names_a_changed_file_beside_the_limits_of_the_report_pack(bundle: Path) -> None:
    path = bundle / "reports" / "report-pack.json"
    pack = _json(path)
    gap = {"surface": "mail", "status": "partial", "message": "mail coverage is partial"}
    pack["reviewer_index"]["known_limits"] = [gap]
    path.write_text(json.dumps(pack), encoding="utf-8")

    summary = enterprise_handoff(bundle)["reviewer_summary"]

    limits = summary["known_limits"]
    assert limits[0] == gap and summary["counts"]["known_limits"] == len(limits)
    [changed] = [row for row in limits if row["surface"] == "bundle_integrity" and row["status"] == "mismatch"]
    assert "1 artifact(s) changed" in changed["message"]
    keys = [(row["surface"], row["status"], row["message"]) for row in limits]
    assert len(keys) == len(set(keys))


def test_verify_pack_reports_files_the_manifest_does_not_list(bundle: Path, tmp_path: Path) -> None:
    pack = _write_pack(bundle, tmp_path)
    (pack / "EXTRA.md").write_text("planted", encoding="utf-8")
    (pack / "source-artifacts" / "normalized").mkdir()
    (pack / "source-artifacts" / "normalized" / "injected.json").write_text("{}", encoding="utf-8")
    (pack / "link.md").symlink_to(pack / "handoff.md")

    result = verify_enterprise_handoff_pack(pack)

    unexpected = sorted(item["path"] for item in result["issues"] if item["code"] == "unexpected_file")
    assert unexpected == ["EXTRA.md", "link.md", "source-artifacts/normalized/injected.json"]
    assert result["valid"] is False


def test_a_pack_carries_no_absolute_path_of_the_operators_machine(bundle: Path, tmp_path: Path) -> None:
    pack = _write_pack(bundle, tmp_path)
    needles = {str(bundle), str(bundle.resolve()), str(tmp_path), str(tmp_path.resolve()), str(pack), str(pack.resolve())}

    offenders = {}
    for path in pack.rglob("*"):
        if path.is_file():
            text = path.read_text(encoding="utf-8", errors="ignore")
            if matching := sorted(needle for needle in needles if needle in text):
                offenders[str(path.relative_to(pack))] = matching

    assert offenders == {}
    manifest = _json(pack / "pack-manifest.json")
    assert manifest["run_dir"] == bundle.name and manifest["output_dir"] == "." and manifest["path_style"] == "pack_relative"
    assert all(not Path(row["path"]).is_absolute() for row in [*manifest["generated_files"], *manifest["source_artifacts"]] if row.get("path"))
    handoff = _json(pack / "handoff.json")
    assert handoff["run_dir"] == bundle.name
    assert set(handoff["review_commands"].values()) == {
        "auditex report render <run-dir> --format md",
        "auditex report api-calls <run-dir> --format md",
        "auditex report proof-table <run-dir> --format md",
        "auditex report handoff <run-dir> --format md",
    }


def test_a_pack_written_with_absolute_paths_by_an_earlier_version_still_verifies(bundle: Path, tmp_path: Path) -> None:
    pack = _write_pack(bundle, tmp_path)
    manifest_path = pack / "pack-manifest.json"
    manifest = _json(manifest_path)
    manifest["output_dir"] = str(pack)
    for row in [*manifest["generated_files"], *manifest["source_artifacts"]]:
        if row.get("path"):
            row["path"] = str(pack / row["path"])
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    moved = tmp_path / "received"
    shutil.move(str(pack), moved)

    assert verify_enterprise_handoff_pack(moved)["valid"] is True


def test_a_pack_refuses_a_directory_that_holds_something_else(bundle: Path, tmp_path: Path, capsys) -> None:
    target = tmp_path / "shared-folder"
    target.mkdir()
    (target / "notes.txt").write_text("someone else's file", encoding="utf-8")

    with pytest.raises(PackOutputError):
        write_enterprise_handoff_pack(bundle, target)
    assert [path.name for path in target.iterdir()] == ["notes.txt"]
    assert auditex_cli.main(["report", "customer-pack", str(bundle), "--output-dir", str(target)]) == 2
    assert "refusing to write a customer pack" in capsys.readouterr().err


def _tree_bytes(root: Path) -> dict[str, bytes]:
    return {path.relative_to(root).as_posix(): path.read_bytes() for path in sorted(root.rglob("*")) if path.is_file()}


def test_a_pack_directory_holding_only_its_own_pack_is_reused_for_the_next_pack(bundle: Path, tmp_path: Path) -> None:
    pack = _write_pack(bundle, tmp_path)

    write_enterprise_handoff_pack(bundle, pack)

    assert verify_enterprise_handoff_pack(pack)["valid"] is True


@pytest.mark.parametrize(
    ("relative", "named"),
    [
        ("source-artifacts/live-readiness.json", "source-artifacts/live-readiness.json"),
        ("operator-notes.txt", "operator-notes.txt"),
        ("source-artifacts/reports/extra/notes.md", "source-artifacts/reports/extra"),
    ],
)
def test_a_pack_directory_with_a_file_its_pack_does_not_list_is_refused_and_left_as_it_was(
    bundle: Path, tmp_path: Path, capsys, relative: str, named: str
) -> None:
    pack = _write_pack(bundle, tmp_path)
    added = pack / relative
    added.parent.mkdir(parents=True, exist_ok=True)
    added.write_text("operator's own file", encoding="utf-8")
    before = _tree_bytes(pack)

    with pytest.raises(PackOutputError) as refused:
        write_enterprise_handoff_pack(bundle, pack)
    message = str(refused.value)
    assert f"'{named}'" in message
    assert "choose a new, empty output folder" in message
    assert str(tmp_path) not in message
    assert _tree_bytes(pack) == before
    assert added.read_text(encoding="utf-8") == "operator's own file"

    assert auditex_cli.main(["report", "customer-pack", str(bundle), "--output-dir", str(pack)]) == 2
    err = capsys.readouterr().err
    assert f"'{named}'" in err and str(tmp_path) not in err
    assert _tree_bytes(pack) == before


def test_a_pack_directory_with_an_empty_folder_its_pack_does_not_list_is_refused(bundle: Path, tmp_path: Path) -> None:
    pack = _write_pack(bundle, tmp_path)
    (pack / "source-artifacts" / "mine").mkdir()
    before = _tree_bytes(pack)

    with pytest.raises(PackOutputError, match="'source-artifacts/mine'"):
        write_enterprise_handoff_pack(bundle, pack)
    assert (pack / "source-artifacts" / "mine").is_dir()
    assert _tree_bytes(pack) == before


def test_a_pack_into_a_new_folder_next_to_a_refused_one_succeeds(bundle: Path, tmp_path: Path) -> None:
    pack = _write_pack(bundle, tmp_path)
    (pack / "operator-notes.txt").write_text("keep me", encoding="utf-8")

    fresh = tmp_path / "pack-2"
    write_enterprise_handoff_pack(bundle, fresh)

    assert verify_enterprise_handoff_pack(fresh)["valid"] is True
    assert (pack / "operator-notes.txt").read_text(encoding="utf-8") == "keep me"


def _after_the_pack_check(monkeypatch: pytest.MonkeyPatch, pack: Path, relative: str, text: str) -> Path:
    """Save an operator file at ``relative`` once the rebuild has checked the folder and before it changes anything."""
    import auditex.report_pack as report_pack

    real = report_pack._unlisted_pack_items
    target = pack / relative

    def check_then_save(*args: Any, **kwargs: Any) -> list[str]:
        result = real(*args, **kwargs)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
        return result

    monkeypatch.setattr(report_pack, "_unlisted_pack_items", check_then_save)
    return target


@pytest.mark.parametrize("relative", ["source-artifacts/operator-note.txt", "source-artifacts/reports/operator-note.txt"])
def test_a_rebuild_keeps_an_operator_file_saved_after_the_folder_was_checked(
    bundle: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, relative: str
) -> None:
    """Review 2.1.3 finding 3: only entries the previous pack lists are removed, never the folder they sit in."""
    pack = _write_pack(bundle, tmp_path)
    note = _after_the_pack_check(monkeypatch, pack, relative, "operator's own note")

    write_enterprise_handoff_pack(bundle, pack)

    assert note.read_text(encoding="utf-8") == "operator's own note"
    assert (pack / "source-artifacts" / "summary.json").is_file()
    assert (pack / "source-artifacts" / "reports" / "report-pack.json").is_file()


@pytest.mark.parametrize("relative", ["source-artifacts/summary.json", "handoff.md", "pack-manifest.json"])
def test_a_rebuild_refuses_to_replace_a_listed_file_changed_after_the_folder_was_checked(
    bundle: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, relative: str
) -> None:
    pack = _write_pack(bundle, tmp_path)
    edited = _after_the_pack_check(monkeypatch, pack, relative, "operator's edit")

    with pytest.raises(PackOutputError) as refused:
        write_enterprise_handoff_pack(bundle, pack)

    assert edited.read_text(encoding="utf-8") == "operator's edit"
    assert f"'{relative}'" in str(refused.value)
    assert "changed after the folder was checked" in str(refused.value)
    assert str(tmp_path) not in str(refused.value)


def test_a_rebuild_refuses_to_overwrite_a_new_file_at_a_pack_path_the_previous_pack_lacked(
    bundle: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pack = _write_pack(bundle, tmp_path)
    (pack / "handoff.md").unlink()  # listed by the previous pack, but not there when the rebuild checks the folder
    created = _after_the_pack_check(monkeypatch, pack, "handoff.md", "operator's handoff draft")

    with pytest.raises(PackOutputError, match="'handoff.md'"):
        write_enterprise_handoff_pack(bundle, pack)

    assert created.read_text(encoding="utf-8") == "operator's handoff draft"


def test_a_rebuild_refuses_a_file_created_between_admission_and_write(
    bundle: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import azure_tenant_audit.private_io as private_io

    pack = _write_pack(bundle, tmp_path)
    target = pack / "handoff.md"
    target.unlink()
    real_link = private_io.os.link

    def create_then_link(src: Any, dst: Any, *args: Any, **kwargs: Any) -> None:
        if dst == "handoff.md":
            target.write_bytes(b"operator's handoff draft\n")
        real_link(src, dst, *args, **kwargs)

    monkeypatch.setattr(private_io.os, "link", create_then_link)
    with pytest.raises(PackOutputError, match="appeared in the pack folder"):
        write_enterprise_handoff_pack(bundle, pack)

    assert target.read_bytes() == b"operator's handoff draft\n"


@pytest.mark.parametrize("link_errno", [errno.EPERM, errno.ENOTSUP, errno.EXDEV])
def test_pack_is_written_without_hard_links_and_preserves_a_racing_file(
    bundle: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, link_errno: int
) -> None:
    import azure_tenant_audit.private_io as private_io

    def unsupported_link(*args: Any, **kwargs: Any) -> None:
        raise OSError(link_errno, "hard links unavailable")

    monkeypatch.setattr(private_io.os, "link", unsupported_link)
    pack = tmp_path / "pack"
    write_enterprise_handoff_pack(bundle, pack)
    assert verify_enterprise_handoff_pack(pack)["valid"] is True
    target = pack / "handoff.md"
    target.unlink()
    original_open = private_io.os.open

    def race_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        if path == "handoff.md" and flags & os.O_EXCL:
            target.write_bytes(b"operator's handoff draft\n")
        return original_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(private_io.os, "open", race_open)
    with pytest.raises(PackOutputError, match="appeared in the pack folder"):
        write_enterprise_handoff_pack(bundle, pack)
    assert target.read_bytes() == b"operator's handoff draft\n"


def test_a_copy_that_fails_without_hard_links_leaves_no_cut_off_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import azure_tenant_audit.private_io as private_io
    from azure_tenant_audit.guarded_io import OutputStorageError

    def unsupported_link(*args: Any, **kwargs: Any) -> None:
        raise OSError(errno.EPERM, "hard links unavailable")

    write_all, writes = private_io._write_all, []

    def full_on_the_copy(fd: int, data: bytes) -> None:
        writes.append(fd)
        if len(writes) == 2:
            write_all(fd, data[:4])
            raise OSError(errno.ENOSPC, "No space left on device")
        write_all(fd, data)

    monkeypatch.setattr(private_io.os, "link", unsupported_link)
    monkeypatch.setattr(private_io, "_write_all", full_on_the_copy)
    with pytest.raises(OutputStorageError, match="Refusing output: the disk is full"):
        private_io.write_private_bytes(tmp_path / "handoff.md", b"the whole handoff", no_clobber=True)

    assert len(writes) == 2 and list(tmp_path.iterdir()) == []


def test_a_rebuild_removes_a_listed_source_artifact_the_new_pack_no_longer_has(bundle: Path, tmp_path: Path) -> None:
    pack = _write_pack(bundle, tmp_path)
    old = pack / "source-artifacts" / "retired.json"
    old.write_text("{}\n", encoding="utf-8")
    manifest = _json(pack / "pack-manifest.json")
    manifest["source_artifacts"].append({"path": "source-artifacts/retired.json", "present": True})
    (pack / "pack-manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

    write_enterprise_handoff_pack(bundle, pack)

    assert not old.exists()
    assert verify_enterprise_handoff_pack(pack)["valid"] is True


def test_an_empty_directory_is_a_fine_place_for_a_pack(bundle: Path, tmp_path: Path) -> None:
    target = tmp_path / "empty"
    target.mkdir()

    write_enterprise_handoff_pack(bundle, target)

    assert verify_enterprise_handoff_pack(target)["valid"] is True


# --- the transport ledger and the read-only wording ----------------------------------------------------------------------


_LEDGER_EVENTS = [
    {"event": "graph.request.started", "details": {"method": "GET", "url": "https://graph.microsoft.com/v1.0/users", "attempt": 1, "params": {}}},
    {"event": "graph.request.completed", "details": {"method": "GET", "url": "https://graph.microsoft.com/v1.0/users", "attempt": 1, "status": 200}},
    {"event": "graph.request.started", "details": {"method": "GET", "url": "https://graph.microsoft.com/v1.0/devices", "attempt": 1, "params": {}}},
    {"event": "command.started", "details": {"adapter": "m365_cli", "command": "m365 purview hold list", "command_words": ["purview", "hold", "list"]}},
    {"event": "command.completed", "details": {"command": "m365 purview hold list", "status": "ok"}},
    {"event": "graph.request.refused", "details": {"method": "DELETE", "url": "https://graph.microsoft.com/v1.0/users/x", "reason": "not a read"}},
]


def _observed_inventory(events: list[dict[str, Any]] = _LEDGER_EVENTS) -> dict[str, Any]:
    return {
        "run_dir": "run",
        **with_observed_ledger(
            {
                "platform": "m365",
                "observed_calls": [{"collector": "identity", "endpoint": "/users", "method": "GET", "api_version": "v1.0", "status": "ok"}],
                "counts": {"observed_calls": 1},
                "safety": {"read_only": True, "no_content_reads": True},
            },
            events,
        ),
    }


def test_api_calls_markdown_renders_the_transport_ledger_beside_the_declared_rows() -> None:
    text = render_api_call_inventory_markdown(_observed_inventory())

    assert "- Declared calls: 1" in text and "- Observed calls: 1" not in text
    assert "## Declared calls" in text and "## Observed calls (transport ledger)" in text
    assert "- Basis: transport_audit_log" in text
    assert "- Graph requests attempted: 2" in text and "- Commands executed: 1" in text
    assert "| GET | /devices | v1.0 | 1 |" in text and "| GET | /users | v1.0 | 1 | 200: 1 |" in text
    assert "| m365_cli | purview hold list | 1 | ok: 1 | True |" in text
    assert "| graph | DELETE /users/x | not a read |" in text
    outside = text.split("### Calls outside the declared set", 1)[1]
    asserted_rows = [line for line in outside.splitlines() if line.startswith(("| graph |", "| command |"))]
    assert asserted_rows == ["| graph | GET /devices |", "| command | m365_cli purview hold list |"]
    assert "- Observed calls outside the declared set: 2" in text
    # The log shows a refused call, so the run is not read-only, and the page says it was observed.
    assert "- Read-only: False (observed in the transport audit log)" in text


def test_a_declared_only_inventory_says_it_is_declared_not_observed() -> None:
    text = render_api_call_inventory_markdown(
        {
            "platform": "google_workspace",
            "observed_calls": [{"collector": "google_directory", "endpoint": "admin.directory.users.list", "method": "GET"}],
            "counts": {"observed_calls": 1},
            "safety": {"read_only": True, "no_content_reads": True},
        }
    )

    assert "Read-only: True (declared, not observed)" in text
    assert "No content reads: True (declared, not observed)" in text
    assert not re.search(r"Read-only: True(?! \()", text)
    assert "No transport ledger in this bundle" in text


def test_the_handoff_and_pack_of_a_replay_say_it_was_replayed_and_never_claim_transport_observation(
    bundle: Path, tmp_path: Path
) -> None:
    """The demo bundle is an offline replay of a saved sample: no tenant was contacted, so no call was observed."""
    pack = _write_pack(bundle, tmp_path)
    handoff = _json(pack / "handoff.json")

    assert handoff["safety"]["observation_basis"] == "offline_replay"
    assert handoff["safety"]["replay_source"] == "demo_tenant.json"
    counts = handoff["counts"]
    assert counts["declared_calls"] == counts["api_calls"]
    assert {"observed_graph_requests", "observed_commands", "observed_outside_declared"} <= set(counts)
    documents = {name: (pack / name).read_text(encoding="utf-8")
                 for name in ("README.md", "handoff.md", "api-calls.md", "report.md")}
    for name, text in documents.items():
        assert "Read-only: True (replayed from demo_tenant.json, no tenant contact)" in text, name
        assert "No content reads: True (replayed from demo_tenant.json, no tenant contact)" in text, name
        assert "observed in the transport audit log" not in text, name
        assert not re.search(r"(Read-only|No content reads): True(?! \()", text), name
    for name in ("README.md", "handoff.md", "api-calls.md"):
        text = documents[name]
        assert "Declared calls:" in text and "- API calls:" not in text, name
        assert "Observed Graph requests" not in text, name
        assert "Observed calls: none (replayed from demo_tenant.json, no tenant contact" in text, name
    assert "- Observation basis: offline_replay" in documents["handoff.md"]
    api = documents["api-calls.md"]
    assert "## Observed calls (transport ledger)" in api and "No transport ledger applies" in api
    assert "Graph requests attempted" not in api
    report = documents["report.md"]  # report.md nests the ledger under its API Calls section
    assert not re.search(r"^## Observed calls", report, re.MULTILINE)
    assert re.search(r"^### Observed calls \(transport ledger\)", report, re.MULTILINE)
    assert "every observed API call" not in documents["README.md"]
    assert "transport audit log recorded no" not in " ".join(row["message"] for row in handoff["limitations"])


def test_a_google_replay_pack_says_it_was_replayed_not_observed_or_merely_declared(google_bundle: Path, tmp_path: Path) -> None:
    pack = _write_pack(google_bundle, tmp_path)
    inventory = _json(google_bundle / "api-inventory.json")
    assert inventory["safety"]["observation_basis"] == "offline_replay"
    assert inventory["safety"]["replay_source"] == "google_workspace_sample.json"

    documents = {name: (pack / name).read_text(encoding="utf-8")
                 for name in ("README.md", "handoff.md", "api-calls.md", "report.md")}
    for name, text in documents.items():
        assert "Read-only: True (replayed from google_workspace_sample.json, no tenant contact)" in text, name
        assert "No content reads: True (replayed from google_workspace_sample.json, no tenant contact)" in text, name
        assert not re.search(r"(Read-only|No content reads): True(?! \()", text), name
        assert "observed in the transport audit log" not in text, name
    handoff = documents["handoff.md"]
    assert "Auditex still stayed read-only" not in handoff
    assert "nothing was observed about calls to a tenant" in handoff
    assert _json(pack / "handoff.json")["safety"]["observation_basis"] == "offline_replay"


def test_a_live_run_keeps_the_transport_wording_and_a_declared_run_keeps_the_declared_wording() -> None:
    live = {
        "handoff_status": "ready",
        "safety": {"read_only": True, "no_content_reads": True, "observation_basis": "transport_audit_log"},
        "counts": {"declared_calls": 3, "observed_graph_requests": 7, "observed_commands": 0, "observed_outside_declared": 0},
    }
    declared = {**live, "safety": {"read_only": True, "no_content_reads": True, "observation_basis": "coverage_ledger_only"}}

    live_text = render_enterprise_handoff_markdown(live)
    declared_text = render_enterprise_handoff_markdown(declared)

    assert "- Read-only: True (observed in the transport audit log)" in live_text
    assert "- Observed Graph requests: 7" in live_text and "replayed" not in live_text
    assert "- Read-only: True (declared, not observed)" in declared_text and "replayed" not in declared_text


def test_the_scope_risk_limitation_claims_read_only_only_when_it_was_observed() -> None:
    observed = {"observation_basis": "transport_audit_log"}
    declared = {"observation_basis": "coverage_ledger_only"}

    seen = _scope_risk_limitation(platform="m365", scope_risk="write_capable_scope_present", write_capable_scopes=["a"], safety=observed, read_only=True)
    unseen = _scope_risk_limitation(platform="google_workspace", scope_risk="write_capable_scope_present", write_capable_scopes=["a"], safety=declared, read_only=True)
    broken = _scope_risk_limitation(platform="m365", scope_risk="read_only_scopes", write_capable_scopes=[], safety=observed, read_only=False)
    bare = _scope_risk_limitation(platform="m365", scope_risk="read_only_scopes", write_capable_scopes=[])

    assert "transport audit log recorded no write" in seen["message"] and "DNS, exposure, Power Platform and Power BI" in seen["message"]
    assert "still stayed read-only" not in seen["message"] + unseen["message"] + broken["message"] + bare["message"]
    assert "stayed read-only" not in seen["message"] + broken["message"]
    assert "was not observed for this run" in unseen["message"] and unseen["observation_basis"] == "coverage_ledger_only"
    assert "not read-only" in broken["message"]
    assert "was not observed for this run" in bare["message"]
    assert seen["write_capable_scopes"] == ["a"]
    content = _scope_risk_limitation(platform="m365", scope_risk="content_capable_scope_present", write_capable_scopes=[],
                                     safety=observed, read_only=True, no_content_reads=False)
    assert "show a request that reads content" in content["message"]
    assert "recorded no write" not in content["message"] and "list endpoints only" not in content["message"]


def test_a_content_capable_google_scope_is_not_filed_under_read_only() -> None:
    drive = "https://www.googleapis.com/auth/drive.readonly"

    assert classify_auth_scope(drive) == "content_capable"
    assert classify_auth_scope("User.Read.All") == "read_only"
    assert classify_auth_scope("https://www.googleapis.com/auth/gmail.settings.basic") == "write_capable"
    summary = build_data_handling_summary(
        platform="google_workspace", mode="live", plane="inventory", collectors=["google_drive_posture"],
        auth_scopes=[drive, "https://www.googleapis.com/auth/admin.directory.user.readonly"],
    )
    assert summary["auth_scope_summary"]["content_capable"] == [drive]
    assert drive not in summary["auth_scope_summary"]["read_only"]
    assert summary["scope_risk"] == "content_capable_scope_present"
    write_capable = build_data_handling_summary(
        platform="google_workspace", mode="live", plane="inventory", collectors=[],
        auth_scopes=[drive, "https://www.googleapis.com/auth/gmail.settings.basic"],
    )
    assert write_capable["scope_risk"] == "write_capable_scope_present"


# --- file modes under a permissive umask (finding: packs, reports and the explorer take the caller's umask) -------------


def test_a_customer_pack_is_private_under_umask_022(bundle: Path, tmp_path: Path, umask_022) -> None:
    pack = tmp_path / "pack"

    write_enterprise_handoff_pack(bundle, pack)

    dirs, files = _modes(pack)
    assert files and {name: mode for name, mode in files.items() if mode != 0o600} == {}
    assert {name: mode for name, mode in dirs.items() if mode != 0o700} == {}
    assert "source-artifacts/reports/report-pack.json" in files and "pack-manifest.json" in files


def test_a_pack_written_into_a_loose_empty_directory_tightens_it(bundle: Path, tmp_path: Path, umask_022) -> None:
    target = tmp_path / "loose"
    target.mkdir()
    target.chmod(0o755)

    write_enterprise_handoff_pack(bundle, target)

    assert stat.S_IMODE(target.stat().st_mode) == 0o700


def test_the_rendered_report_and_the_explorer_are_private_inside_the_run(bundle: Path, umask_022) -> None:
    (bundle / "reports").chmod(0o700)

    rendered = render_report(run_dir=str(bundle), format_name="html", profile="local")
    page = write_explorer([bundle], bundle / "reports" / "explorer.html")
    assert stat.S_IMODE(page.lstat().st_mode) == 0o600, page
    via_cli = auditex_cli.main(["report", "explorer", str(bundle)])

    assert via_cli == 0
    for path in (Path(rendered["output_path"]), page):
        assert stat.S_IMODE(path.lstat().st_mode) == 0o600, path
    dirs, files = _modes(bundle)
    assert {name: mode for name, mode in files.items() if mode != 0o600} == {}
    assert {name: mode for name, mode in dirs.items() if mode != 0o700} == {}
    assert verify_bundle_hashes(bundle)["status"] == "verified"


def test_a_report_payload_written_with_output_is_private_and_leaves_existing_directories_alone(bundle: Path, tmp_path: Path, umask_022, capsys) -> None:
    existing = tmp_path / "shared"
    existing.mkdir()
    existing.chmod(0o755)
    target = existing / "nested" / "deeper" / "api-calls.md"

    rc = auditex_cli.main(["report", "api-calls", str(bundle), "--format", "md", "--output", str(target)])

    assert rc == 0 and target.is_file()
    capsys.readouterr()
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert stat.S_IMODE(target.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(target.parent.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(existing.stat().st_mode) == 0o755


def test_the_private_writer_tightens_an_existing_file_and_never_writes_through_a_link(tmp_path: Path, umask_022) -> None:
    loose = tmp_path / "loose.txt"
    loose.write_text("old", encoding="utf-8")
    loose.chmod(0o644)
    victim = tmp_path / "victim.txt"
    victim.write_text("untouched", encoding="utf-8")
    link = tmp_path / "link.txt"
    link.symlink_to(victim)

    write_private_text(loose, "new")
    # A destination that is a link is refused outright: no write through it and no replacement of it.
    with pytest.raises(UnsafeRunFileError):
        write_private_text(link, "through the link?")
    write_private_text(tmp_path / "deep" / "new.txt", "new")

    assert loose.read_text(encoding="utf-8") == "new" and stat.S_IMODE(loose.stat().st_mode) == 0o600
    assert victim.read_text(encoding="utf-8") == "untouched"
    assert link.is_symlink() and link.resolve() == victim.resolve()
    assert sorted(path.name for path in tmp_path.iterdir() if path.name.startswith("link")) == ["link.txt"]
    assert stat.S_IMODE((tmp_path / "deep").stat().st_mode) == 0o700
    assert stat.S_IMODE((tmp_path / "deep" / "new.txt").stat().st_mode) == 0o600
    assert not [path for path in tmp_path.rglob("*.tmp")]


def test_the_handoff_markdown_names_the_basis_next_to_the_flags(bundle: Path) -> None:
    text = render_enterprise_handoff_markdown(enterprise_handoff(bundle))

    assert "- Read-only: True (replayed from demo_tenant.json, no tenant contact)" in text
    assert "- Observation basis: offline_replay" in text
    assert "- Declared calls:" in text and "- Observed calls: none (replayed from demo_tenant.json, no tenant contact)" in text
    assert "Observed Graph requests" not in text


def _with_people(run_dir: Path, *names: str) -> None:
    """Directory accounts with these display names, in a run whose hash manifest is written again."""
    from gate_support import rehash

    users = [{"kind": "user", "key": f"user:p{number}", "id": f"p{number}", "display_name": name,
              "principal_name": f"p{number}@contoso.example"} for number, name in enumerate(names)]
    (run_dir / "normalized" / "users.json").write_text(json.dumps({"kind": "users", "records": users}), encoding="utf-8")
    rehash(run_dir)


def test_accounts_named_like_product_files_do_not_break_a_pack(tmp_path: Path) -> None:
    from gate_support import offline_run

    run_dir = offline_run(tmp_path)
    _with_people(run_dir, "Snapshot", "Summary", "Handoff", "Checksums", "Artifacts", "Operator", "Customer", "Priya Kovalenko")
    pack = tmp_path / "pack"
    write_enterprise_handoff_pack(run_dir, pack)

    verified = verify_enterprise_handoff_pack(pack)
    assert verified["issues"] == [] and verified["valid"] is True
    for name in ("README.md", "handoff.md", "report.md", "proof-table.md"):
        assert "The proof rows cite records in `normalized/` of the original run." in (pack / name).read_text(encoding="utf-8")
    assert (pack / "source-artifacts" / "bundle-hashes.json").read_bytes() == (run_dir / "bundle-hashes.json").read_bytes()


def test_a_pack_that_could_not_carry_its_hash_manifest_is_refused_before_anything_is_written(tmp_path: Path) -> None:
    from gate_support import offline_run

    run_dir = offline_run(tmp_path)
    (run_dir / "chunks").mkdir(exist_ok=True)
    (run_dir / "chunks" / "case-priya-kovalenko.json").write_text("{}", encoding="utf-8")
    _with_people(run_dir, "Priya Kovalenko")

    with pytest.raises(BundleIntegrityError, match="masked for a customer"):
        write_enterprise_handoff_pack(run_dir, tmp_path / "pack")
    assert not (tmp_path / "pack").exists()


def test_verify_pack_reports_a_waiver_that_expired_after_the_pack_was_written(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from datetime import date, timedelta

    from gate_support import finding, offline_run, write_findings

    from azure_tenant_audit import waivers

    run_dir = offline_run(tmp_path)
    expires = date.today() + timedelta(days=10)
    write_findings(run_dir, [finding("f1", status="accepted_risk", waiver={
        "finding_id": "f1", "owner": "ops", "reason": "planned", "expires_on": expires.isoformat()})])
    pack = _write_pack(run_dir, tmp_path)

    class Later(date):
        @classmethod
        def today(cls) -> date:
            return expires + timedelta(days=1)

    monkeypatch.setattr(waivers, "date", Later)
    issues = verify_enterprise_handoff_pack(pack)["issues"]
    assert [(issue["code"], issue["stale_count"], issue["findings"]) for issue in issues] == [("stale_accepted_risk", 1, ["f1"])]
