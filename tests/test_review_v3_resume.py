"""A resumed run reports on the whole run folder, and a preflight block is a block (review v3 defects 9 to 12).

``--resume-from`` reuses a run folder. It used to evaluate only the collectors selected in the new session, rewrite
findings and blockers only when there were some, and leave the earlier session's normalized sections, blockers and
time window behind, so it could report on half a bundle. These tests resume real (scripted) runs and read what is on disk.
"""
from __future__ import annotations

import json
import os
import shutil
from pathlib import Path
from typing import Any

import pytest
from scripted_collectors import (
    Scripted,
    failed_step,
    load,
    ok_row,
    ok_step,
    run_scripted,
    sample,
)

from auditex.gate import gate_findings
from azure_tenant_audit.collectors.mailbox_forwarding import MailboxForwardingCollector
from azure_tenant_audit.graph import GraphError
from azure_tenant_audit.guarded_io import UnsafeRunFileError
from azure_tenant_audit.output import AuditWriter

ADMIN_COLLECTORS = ("identity", "identity_governance", "auth_methods", "licensing")


def _admin_registry() -> dict[str, Scripted]:
    fixture = sample("admin_set_result.json")
    return {name: Scripted(name, ok_step(name, fixture[name])) for name in ADMIN_COLLECTORS}


def _run_dir(tmp_path: Path) -> Path:
    return tmp_path / "acme-resume"


def _finding_ids(run_dir: Path) -> set[str]:
    return {str(item["id"]) for item in load(run_dir / "findings" / "findings.json") or []}


def test_a_resume_that_narrows_the_collector_set_still_reports_on_every_finished_collector(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    registry = _admin_registry()
    assert run_scripted(monkeypatch, tmp_path, registry, ",".join(ADMIN_COLLECTORS), run_name="resume") == 0
    run_dir = _run_dir(tmp_path)
    first_findings = _finding_ids(run_dir)
    assert first_findings, "the sample raises findings"

    rc = run_scripted(monkeypatch, tmp_path, registry, "licensing", "--resume-from", str(run_dir), run_name="resume")

    assert rc == 0
    # Every finished collector is carried, not only the one selected: nothing ran again.
    assert [registry[name].calls for name in ADMIN_COLLECTORS] == [1, 1, 1, 1]
    manifest = load(run_dir / "run-manifest.json")
    assert set(manifest["selected_collectors"]) == set(ADMIN_COLLECTORS)
    assert _finding_ids(run_dir) == first_findings
    pack = load(run_dir / "reports" / "report-pack.json")
    assert {str(item["id"]) for item in pack["findings"]} == first_findings
    assert manifest["findings_count"] == len(first_findings)
    assert (run_dir / "normalized" / "users.json").exists()
    summary = load(run_dir / "summary.json")
    assert {row["name"] for row in summary["collectors"]} == set(ADMIN_COLLECTORS)
    result = gate_findings(run_dir=str(run_dir), fail_on="critical")
    assert result.get("code") not in {"findings_inconsistent", "contract_invalid"}, result


def test_a_resume_drops_the_normalized_sections_of_a_collector_it_no_longer_holds(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    users = {"users": {"value": [{"id": "u1", "displayName": "U One", "userPrincipalName": "u1@x.test", "accountEnabled": True}]},
             "groups": {"error": "503", "error_class": "service_unavailable"}}
    partial_identity = ("partial", [ok_row("identity", "users"), failed_step("identity", "groups")[1][0]], users)
    registry = {"identity": Scripted("identity", partial_identity), "licensing": Scripted("licensing", ok_step("licensing", {"subscribedSkus": {"value": []}}))}
    assert run_scripted(monkeypatch, tmp_path, registry, "identity,licensing", run_name="resume") == 1
    run_dir = _run_dir(tmp_path)
    assert (run_dir / "normalized" / "users.json").exists()

    rc = run_scripted(monkeypatch, tmp_path, registry, "licensing", "--resume-from", str(run_dir), run_name="resume")

    # identity was partial, so it is neither carried nor selected: the run stays partial and holds none of its evidence.
    assert rc == 1
    assert not (run_dir / "normalized" / "users.json").exists()
    assert "normalized/users.json" not in load(run_dir / "run-manifest.json")["artifacts"]
    assert load(run_dir / "run-manifest.json")["overall_status"] == "partial"
    assert registry["identity"].calls == 1, "a collector outside the session is not re-run, it is reported as a gap"


def test_a_collector_that_succeeds_on_resume_removes_its_old_blocker(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    licensing = Scripted("licensing", failed_step("licensing", "subscribedSkus"), ok_step("licensing", {"subscribedSkus": {"value": []}}))
    registry = {"licensing": licensing}
    assert run_scripted(monkeypatch, tmp_path, registry, "licensing", run_name="resume") == 1
    run_dir = _run_dir(tmp_path)
    assert [item["collector"] for item in load(run_dir / "blockers" / "blockers.json")] == ["licensing"]
    assert any(item["rule_id"].startswith("collector.issue.") for item in load(run_dir / "findings" / "findings.json"))

    rc = run_scripted(monkeypatch, tmp_path, registry, "licensing", "--resume-from", str(run_dir), run_name="resume")

    assert rc == 0 and licensing.calls == 2
    assert not (run_dir / "blockers" / "blockers.json").exists()
    assert not (run_dir / "diagnostics.json").exists()
    manifest = load(run_dir / "run-manifest.json")
    assert manifest["overall_status"] == "ok"
    assert "blockers_path" not in manifest and not manifest.get("blocker_count")
    assert not (run_dir / "findings" / "findings.json").exists() and "findings_path" not in manifest
    assert gate_findings(run_dir=str(run_dir), fail_on="critical")["status"] == "pass"


def test_a_resume_after_an_interrupted_session_keeps_the_coverage_and_summary_of_the_finished_collector(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    identity_payload = {"users": {"value": [{"id": "u1", "displayName": "U", "userPrincipalName": "u@x.test"}]}}
    registry = {
        "identity": Scripted("identity", ok_step("identity", identity_payload)),
        "licensing": Scripted("licensing", KeyboardInterrupt(), ok_step("licensing", {"subscribedSkus": {"value": []}})),
    }
    with pytest.raises(KeyboardInterrupt):
        run_scripted(monkeypatch, tmp_path, registry, "identity,licensing", run_name="resume")
    run_dir = _run_dir(tmp_path)
    assert not (run_dir / "coverage.json").exists(), "an interrupted session never finalised its coverage"

    rc = run_scripted(monkeypatch, tmp_path, registry, "identity,licensing", "--resume-from", str(run_dir), run_name="resume")

    assert rc == 0
    assert registry["identity"].calls == 1 and registry["licensing"].calls == 2
    coverage = load(run_dir / "coverage.json")
    assert {row["collector"] for row in coverage} == {"identity", "licensing"}
    summary = load(run_dir / "summary.json")
    assert sorted(row["name"] for row in summary["collectors"]) == ["identity", "licensing"]
    ledger = {row["collector"]: row["coverage_status"] for row in load(run_dir / "normalized" / "coverage_ledger.json")["records"]}
    assert ledger["identity"].startswith("complete")


@pytest.mark.parametrize(("resumed_window", "reruns"), [
    (("2026-10-01T00:00:00Z", "2026-10-01T01:00:00Z"), False),
    ((None, None), True),
    (("2026-10-02T00:00:00Z", "2026-10-02T01:00:00Z"), True),
], ids=["same window", "no window", "another window"])
def test_a_resume_under_another_time_window_re_runs_a_windowed_collector(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, resumed_window: tuple[str | None, str | None], reruns: bool
) -> None:
    security = Scripted("security", ok_step("security", {"signIns": {"value": []}, "directoryAudits": {"value": []}}), windowed=True)
    identity = Scripted("identity", ok_step("identity", {"users": {"value": []}}))
    registry = {"security": security, "identity": identity}
    window = ("--since", "2026-10-01T00:00:00Z", "--until", "2026-10-01T01:00:00Z")
    assert run_scripted(monkeypatch, tmp_path, registry, "security,identity", *window, run_name="resume") == 0
    run_dir = _run_dir(tmp_path)
    assert load(run_dir / "checkpoints" / "checkpoint-state.json")["collectors"]["security"]["since"] == "2026-10-01T00:00:00Z"

    extra = [item for key, value in zip(("--since", "--until"), resumed_window, strict=False) if value for item in (key, value)]
    assert run_scripted(monkeypatch, tmp_path, registry, "security,identity", "--resume-from", str(run_dir), *extra, run_name="resume") == 0

    assert security.calls == (2 if reruns else 1)
    assert identity.calls == 1, "a collector that does not read a window is carried whatever the window"
    manifest = load(run_dir / "run-manifest.json")
    assert (manifest["time_window"]["since"], manifest["time_window"]["until"]) == resumed_window
    recorded = load(run_dir / "checkpoints" / "checkpoint-state.json")["collectors"]["security"]
    assert (recorded["since"], recorded["until"]) == resumed_window


def test_a_checkpoint_from_before_windows_were_recorded_is_re_run_only_under_a_window(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    security = Scripted("security", ok_step("security", {"signIns": {"value": []}}), windowed=True)
    registry = {"security": security}
    assert run_scripted(monkeypatch, tmp_path, registry, "security", run_name="resume") == 0
    run_dir = _run_dir(tmp_path)
    state_path = run_dir / "checkpoints" / "checkpoint-state.json"
    state = json.loads(state_path.read_text(encoding="utf-8"))
    state["collectors"]["security"].pop("since")
    state["collectors"]["security"].pop("until")
    state_path.write_text(json.dumps(state), encoding="utf-8")

    assert run_scripted(monkeypatch, tmp_path, registry, "security", "--resume-from", str(run_dir), run_name="resume") == 0
    assert security.calls == 1, "no window asked for, none recorded: nothing to contradict"
    assert run_scripted(monkeypatch, tmp_path, registry, "security", "--resume-from", str(run_dir), "--since", "2026-10-01T00:00:00Z", run_name="resume") == 0
    assert security.calls == 2


def _blocked_auth_methods() -> Scripted:
    return Scripted("auth_methods", failed_step("auth_methods", "userRegistrationDetails", error_class="insufficient_permissions", error="403 Forbidden"))


def test_a_collector_the_preflight_skipped_as_blocked_is_a_blocked_collector_with_a_blocker(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    registry = {"auth_methods": _blocked_auth_methods(), "licensing": Scripted("licensing", ok_step("licensing", {"subscribedSkus": {"value": [{"skuId": "s"}]}}))}

    rc = run_scripted(monkeypatch, tmp_path, registry, "auth_methods,licensing", "--probe-first", run_name="probe")

    run_dir = tmp_path / "acme-probe"
    assert rc == 1
    ledger = {row["collector"]: row for row in load(run_dir / "normalized" / "coverage_ledger.json")["records"]}
    assert ledger["auth_methods"]["coverage_status"] == "blocked_permission", "not not_applicable"
    assert ledger["licensing"]["coverage_status"].startswith("complete")
    blockers = load(run_dir / "blockers" / "blockers.json")
    assert [(item["collector"], item["error_class"]) for item in blockers] == [("auth_methods", "insufficient_permissions")]
    assert "403" in blockers[0]["error"]
    assert [row["name"] for row in load(run_dir / "summary.json")["collectors"] if row["status"] == "skipped"] == ["auth_methods"]
    refused = gate_findings(run_dir=str(run_dir), fail_on="critical")
    assert refused["status"] == "blocked" and refused["code"] == "incomplete_coverage"
    accepted = gate_findings(run_dir=str(run_dir), fail_on="critical", allow_partial=True)
    assert accepted["status"] == "pass"
    assert any("auth_methods=blocked_permission" in warning for warning in accepted["warnings"]), accepted["warnings"]


def test_a_resume_re_probes_a_collector_the_preflight_skipped(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    auth = Scripted(
        "auth_methods",
        failed_step("auth_methods", "userRegistrationDetails", error_class="insufficient_permissions", error="403 Forbidden"),
        ok_step("auth_methods", {"userRegistrationDetails": {"value": [{"id": "u", "isMfaRegistered": True}]}}),
    )
    registry: dict[str, Any] = {"auth_methods": auth}
    assert run_scripted(monkeypatch, tmp_path, registry, "auth_methods", "--probe-first", run_name="probe") == 1
    run_dir = tmp_path / "acme-probe"

    rc = run_scripted(monkeypatch, tmp_path, registry, "auth_methods", "--probe-first", "--resume-from", str(run_dir), run_name="probe")

    assert rc == 0
    ledger = {row["collector"]: row["coverage_status"] for row in load(run_dir / "normalized" / "coverage_ledger.json")["records"]}
    assert ledger["auth_methods"].startswith("complete")
    assert not (run_dir / "blockers" / "blockers.json").exists()


# ---- what a resumed run may say about evidence of an earlier session ------------------------------------------------

_SECURITY = {"signIns": {"value": [{"id": "s1"}]}, "directoryAudits": {"value": []}}
_LICENCES = {"subscribedSkus": {"value": [{"skuId": "s"}]}}


def _state(run_dir: Path) -> tuple[Path, dict[str, Any]]:
    path = run_dir / "checkpoints" / "checkpoint-state.json"
    return path, json.loads(path.read_text(encoding="utf-8"))


@pytest.mark.parametrize("manifest_left", [True, False], ids=["finalised run", "interrupted run"])
def test_a_resumed_run_keeps_the_date_its_evidence_was_read_on(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, manifest_left: bool
) -> None:
    registry = {"identity": Scripted("identity", ok_step("identity", {"users": {"value": []}})),
                "licensing": Scripted("licensing", ok_step("licensing", _LICENCES))}
    assert run_scripted(monkeypatch, tmp_path, registry, "identity", run_name="resume") == 0
    run_dir = _run_dir(tmp_path)
    path, state = _state(run_dir)
    state["collectors"]["identity"]["ts_utc"] = "2026-03-01T09:00:00Z"
    path.write_text(json.dumps(state), encoding="utf-8")
    manifest_path = run_dir / "run-manifest.json"
    if manifest_left:
        manifest_path.write_text(json.dumps({**load(manifest_path), "created_utc": "2026-03-01T08:59:00Z"}), encoding="utf-8")
    else:
        # What finalisation writes last: an interrupted session has neither.
        manifest_path.unlink()
        shutil.rmtree(run_dir / "operator-inputs")

    assert run_scripted(monkeypatch, tmp_path, registry, "licensing", "--resume-from", str(run_dir), run_name="resume") == 0

    manifest = load(manifest_path)
    assert manifest["created_utc"] == ("2026-03-01T08:59:00Z" if manifest_left else "2026-03-01T09:00:00Z")
    assert manifest["resumed_utc"] > manifest["created_utc"]
    rows = {row["name"]: row for row in load(run_dir / "summary.json")["collectors"]}
    assert rows["identity"]["collected_at"] == "2026-03-01T09:00:00Z" and "2026-03-01" in rows["identity"]["message"]
    assert "collected_at" not in rows["licensing"]


def _date_back(run_dir: Path, stamp: str, *, created: str | None = None) -> None:
    path, state = _state(run_dir)
    for collector in state["collectors"].values():
        collector["ts_utc"] = stamp
    path.write_text(json.dumps(state), encoding="utf-8")
    manifest_path = run_dir / "run-manifest.json"
    manifest_path.write_text(json.dumps({**load(manifest_path), "created_utc": created or stamp}), encoding="utf-8")


def test_a_run_that_an_earlier_version_resumed_gets_the_date_of_its_oldest_evidence_back(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    registry = {"licensing": Scripted("licensing", ok_step("licensing", _LICENCES))}
    run_scripted(monkeypatch, tmp_path, registry, "licensing", run_name="resume")
    run_dir = _run_dir(tmp_path)
    _date_back(run_dir, "2026-03-01T09:00:00Z", created="2026-12-20T09:00:00Z")  # it wrote the date of the resume

    run_scripted(monkeypatch, tmp_path, registry, "licensing", "--resume-from", str(run_dir), run_name="resume")

    assert load(run_dir / "run-manifest.json")["created_utc"] == "2026-03-01T09:00:00Z"


def test_sections_kept_from_an_earlier_session_keep_their_date_when_the_new_read_fails(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    payload = sample("known_bad_result.json")["exchange_policy"]
    registry = {"exchange_policy": Scripted("exchange_policy", ok_step("exchange_policy", payload), RuntimeError("no session"))}
    run_scripted(monkeypatch, tmp_path, registry, "exchange_policy", run_name="resume")
    run_dir = _run_dir(tmp_path)
    _date_back(run_dir, "2026-03-01T09:00:00Z")
    users = tmp_path / "users.txt"
    users.write_text("ceo@contoso.test\n", encoding="utf-8")
    users.chmod(0o600)

    run_scripted(monkeypatch, tmp_path, registry, "exchange_policy", "--resume-from", str(run_dir),
                 "--sensitive-users", str(users), run_name="resume")

    assert registry["exchange_policy"].calls == 2
    dates = {ref["collected_at"] for item in load(run_dir / "findings" / "findings.json") for ref in item["evidence_refs"]
             if ref["artifact_path"] == "normalized/exchange_policy_objects.json"}
    assert dates == {"2026-03-01T09:00:00Z"}
    assert load(run_dir / "summary.json")["collectors"][0]["collected_at"] == "2026-03-01T09:00:00Z"
    assert _state(run_dir)[1]["collectors"]["exchange_policy"]["collected_at"] == "2026-03-01T09:00:00Z"


def test_an_export_operation_taken_from_the_checkpoint_keeps_its_date() -> None:
    from azure_tenant_audit.cli import _kept_from_earlier

    payload = {"auditLog": {"source": "checkpoint", "status": "ok"}, "labels": {"source": "command", "value": []}}
    operations = {"auditLog": {"ts_utc": "2026-03-01T09:00:00Z"}, "labels": {"ts_utc": "2026-02-01T09:00:00Z"}}
    assert _kept_from_earlier(payload, None, {}, operations) == "2026-03-01T09:00:00Z"
    assert _kept_from_earlier({"labels": payload["labels"]}, None, {}, operations) is None


def test_evidence_references_of_a_resumed_run_say_when_each_collector_was_read(tmp_path: Path) -> None:
    from azure_tenant_audit.evidence_refs import seal_findings

    (tmp_path / "raw").mkdir()
    findings = []
    for name in ("identity", "licensing"):
        (tmp_path / "raw" / f"{name}.json").write_text('{"rows": {"value": []}}', encoding="utf-8")
        findings.append({"id": name, "collector": name, "evidence_refs": [
            {"artifact_path": f"raw/{name}.json", "artifact_kind": "raw_json", "collector": name}]})

    sealed = seal_findings(tmp_path, findings, created_utc="2026-03-01T08:59:00Z", collected_at={"licensing": "2026-05-01T09:00:00Z"})

    assert [item["evidence_refs"][0]["collected_at"] for item in sealed] == ["2026-03-01T08:59:00Z", "2026-05-01T09:00:00Z"]


@pytest.mark.parametrize("old_folder", [False, True], ids=["tenant in the checkpoint", "tenant only in the audit log"])
def test_a_run_is_not_resumed_with_another_tenant(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, old_folder: bool) -> None:
    registry = {"security": Scripted("security", ok_step("security", _SECURITY)), "defender": Scripted("defender", KeyboardInterrupt())}
    with pytest.raises(KeyboardInterrupt):
        run_scripted(monkeypatch, tmp_path, registry, "security,defender", run_name="resume")
    run_dir = _run_dir(tmp_path)
    path, state = _state(run_dir)
    assert state["tenant_id"] == "t-123" and not (run_dir / "run-manifest.json").exists()
    if old_folder:
        del state["tenant_id"]
        path.write_text(json.dumps(state), encoding="utf-8")

    with pytest.raises(UnsafeRunFileError, match="another --tenant-id"):
        run_scripted(monkeypatch, tmp_path, registry, "security", "--resume-from", str(run_dir), "--tenant-id", "t-999", run_name="resume")
    assert registry["security"].calls == 1
    assert run_scripted(monkeypatch, tmp_path, registry, "security", "--resume-from", str(run_dir), "--tenant-id", "T-123", run_name="resume") == 0


_TENANT_A, _TENANT_B = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"


@pytest.mark.parametrize(("session", "refused"), [
    ({"tenant_id": _TENANT_B}, True),
    ({"tenant_id": "fabrikam.example", "auth_context": {"token_claims": {"tenant_id": _TENANT_B}}}, True),
    ({"tenant_id": "contoso.example", "auth_context": {"token_claims": {"tenant_id": _TENANT_A.upper()}}}, False),
])
def test_a_folder_that_an_earlier_version_continued_with_another_tenant_is_refused(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, session: dict[str, Any], refused: bool
) -> None:
    organisation = {"organization": {"value": [{"id": _TENANT_A, "displayName": "A"}]}, "users": {"value": []}}
    registry = {"identity": Scripted("identity", ok_step("identity", organisation)),
                "licensing": Scripted("licensing", ok_step("licensing", _LICENCES))}
    run_scripted(monkeypatch, tmp_path, registry, "identity", "--tenant-id", _TENANT_A, run_name="resume")
    run_dir = _run_dir(tmp_path)
    assert load(run_dir / "run-manifest.json")["tenant_id"] == _TENANT_A
    AuditWriter(tmp_path, "acme", run_dir=run_dir).log_event("run.started", "Live run started", session)
    path, state = _state(run_dir)
    state.pop("tenant_id", None)
    path.write_text(json.dumps(state), encoding="utf-8")

    def resume() -> int:
        return run_scripted(monkeypatch, tmp_path, registry, "licensing", "--resume-from", str(run_dir),
                            "--tenant-id", _TENANT_A, run_name="resume")

    if refused:
        with pytest.raises(UnsafeRunFileError, match="more than one tenant"):
            resume()
        assert registry["licensing"].calls == 0
    else:
        assert resume() == 0


def test_a_folder_that_names_no_tenant_is_not_resumed(tmp_path: Path) -> None:
    first = AuditWriter(tmp_path, "acme", run_name="resume")
    first.write_checkpoint("identity", {"status": "ok"})

    with pytest.raises(UnsafeRunFileError, match="does not record which tenant"):
        AuditWriter(tmp_path, "acme", run_dir=first.run_dir, tenant_id="t-123")


@pytest.mark.parametrize("case", ["not selected", "blocked by the preflight"])
def test_a_collector_whose_earlier_result_does_not_stand_leaves_no_complete_surface(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, case: str
) -> None:
    steps = [ok_step("security", _SECURITY), failed_step("security", "signIns", error_class="insufficient_permissions")]
    registry = {"security": Scripted("security", *steps, windowed=True), "licensing": Scripted("licensing", ok_step("licensing", _LICENCES))}
    assert run_scripted(monkeypatch, tmp_path, registry, "security,licensing", run_name="resume") == 0
    run_dir = _run_dir(tmp_path)
    selection = ["licensing"] if case == "not selected" else ["security,licensing", "--probe-first"]

    assert run_scripted(monkeypatch, tmp_path, registry, *selection, "--since", "2026-10-01T00:00:00Z",
                        "--resume-from", str(run_dir), run_name="resume") == 1

    manifest = load(run_dir / "run-manifest.json")
    assert {row["surface"]: row["status"] for row in manifest["surface_coverage"]}["security"] == "blocked"
    assert [gap["collectors"] for gap in manifest["coverage_gaps"]] == [["security"]]
    assert [row["name"] for row in load(run_dir / "summary.json")["collectors"]].count("security") == 1
    assert "security" not in {row["collector"] for row in load(run_dir / "coverage.json")}


@pytest.mark.parametrize("second", [RuntimeError("boom"), failed_step("security", "signIns", "directoryAudits")],
                         ids=["crashed", "partial"])
def test_a_collector_that_failed_in_an_interrupted_session_leaves_no_complete_surface(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, second: Any
) -> None:
    registry = {"security": Scripted("security", ok_step("security", _SECURITY), second, windowed=True),
                "licensing": Scripted("licensing", ok_step("licensing", _LICENCES)),
                "identity": Scripted("identity", KeyboardInterrupt())}
    assert run_scripted(monkeypatch, tmp_path, registry, "security,licensing", run_name="resume") == 0
    run_dir = _run_dir(tmp_path)
    with pytest.raises(KeyboardInterrupt):
        run_scripted(monkeypatch, tmp_path, registry, "security,identity", "--since", "2026-10-01T00:00:00Z",
                     "--resume-from", str(run_dir), run_name="resume")
    assert _state(run_dir)[1]["collectors"]["security"]["status"] != "ok"

    assert run_scripted(monkeypatch, tmp_path, registry, "licensing", "--resume-from", str(run_dir), run_name="resume") == 1

    manifest = load(run_dir / "run-manifest.json")
    assert {row["surface"]: row["status"] for row in manifest["surface_coverage"]}["security"] == "blocked"
    assert [gap["collectors"] for gap in manifest["coverage_gaps"]] == [["security"]]
    assert "security" not in {row["collector"] for row in load(run_dir / "coverage.json")}


def test_a_partial_collector_that_is_not_read_again_keeps_its_rows(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    registry = {"security": Scripted("security", failed_step("security", "signIns")),
                "licensing": Scripted("licensing", ok_step("licensing", _LICENCES))}
    run_scripted(monkeypatch, tmp_path, registry, "security,licensing", run_name="resume")
    run_dir = _run_dir(tmp_path)

    run_scripted(monkeypatch, tmp_path, registry, "licensing", "--resume-from", str(run_dir), run_name="resume")

    assert {row["name"]: row["status"] for row in load(run_dir / "summary.json")["collectors"]}["security"] == "partial"
    assert "signIns" in {row["name"] for row in load(run_dir / "coverage.json")}


def test_a_collector_read_again_leaves_no_page_of_the_earlier_session(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    class Paged:
        name = "identity"
        pages = 3

        def run(self, context: dict[str, Any]) -> Any:
            files = [context["chunk_writer"]("identity", "users", page, [{"id": f"u{page}"}], {"page": page})
                     for page in range(1, self.pages + 1)]
            step = ("partial" if self.pages > 1 else "ok", [ok_row("identity", "users")], {"users": {"chunk_files": files}})
            return Scripted("identity", step).run(context)

    collector = Paged()
    run_scripted(monkeypatch, tmp_path, {"identity": collector}, "identity", run_name="resume")
    run_dir = _run_dir(tmp_path)
    assert len(list((run_dir / "chunks" / "identity").glob("*.jsonl"))) == 3
    collector.pages = 1

    assert run_scripted(monkeypatch, tmp_path, {"identity": collector}, "identity", "--resume-from", str(run_dir), run_name="resume") == 0

    kept = ["chunks/identity/users-00001.jsonl", "chunks/identity/users-00001.meta.json"]
    assert sorted(str(path.relative_to(run_dir)) for path in (run_dir / "chunks" / "identity").iterdir()) == kept
    assert sorted(item for item in load(run_dir / "run-manifest.json")["artifacts"] if item.startswith("chunks/identity/")) == kept


def test_a_run_folder_is_written_by_one_process_at_a_time(tmp_path: Path) -> None:
    import subprocess
    import sys

    writer = AuditWriter(tmp_path, "acme", run_name="resume")
    script = (
        "import sys; from pathlib import Path; from azure_tenant_audit.output import AuditWriter\n"
        "try: AuditWriter(Path(sys.argv[1]).parent, 'acme', run_dir=Path(sys.argv[1]))\n"
        "except OSError as exc: sys.exit(str(exc))\n"
    )

    def second() -> subprocess.CompletedProcess[str]:
        return subprocess.run([sys.executable, "-c", script, str(writer.run_dir)], capture_output=True, text=True,
                              env={**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)}, check=False)

    refused = second()
    assert refused.returncode == 1 and "in use by another Auditex process" in refused.stderr
    writer.release_run_lock()
    assert second().returncode == 0


def test_a_preflight_that_blocks_everything_still_reports_its_gaps(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    assert run_scripted(monkeypatch, tmp_path, {"auth_methods": _blocked_auth_methods()}, "auth_methods", "--probe-first",
                        run_name="resume") == 1

    run_dir = _run_dir(tmp_path)
    assert "nothing was read: auth_methods" in caplog.text
    assert load(run_dir / "validation.json")["valid"] is True
    assert [item["collector"] for item in load(run_dir / "blockers" / "blockers.json")] == ["auth_methods"]
    assert [gap["collectors"] for gap in load(run_dir / "run-manifest.json")["coverage_gaps"]] == [["auth_methods"]]


class _Mailboxes:
    """Graph answers for a mailbox sweep that is interrupted when it reaches ``stop_at``."""

    def __init__(self, stop_at: str | None = None, domains: tuple[str, ...] = ("x.test",)) -> None:
        self.stop_at, self.domains, self.read = stop_at, domains, []

    def get_all(self, path: str, params: Any = None) -> list[dict[str, Any]]:  # noqa: ARG002
        if path == "/domains":
            return [{"id": name, "isVerified": True} for name in self.domains]
        return [{"id": f"u{number}", "userPrincipalName": f"u{number}@x.test", "mail": f"u{number}@x.test",
                 "accountEnabled": True, "userType": "Member"} for number in range(1, 5)]

    def get_json(self, path: str, **_: Any) -> dict[str, Any]:
        user = path.split("/")[2]
        if user == self.stop_at:
            raise KeyboardInterrupt
        if path.endswith("/mailboxSettings"):
            return {}
        self.read.append(user)
        if user == "u2" and self.stop_at:
            raise GraphError("denied", status=403)
        return {"value": [{"id": f"rule-{user}", "displayName": "r", "isEnabled": True, "conditions": {},
                           "actions": {"forwardTo": [{"emailAddress": {"address": "someone@else.test"}}]}}]}


def _sweep(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, graph: _Mailboxes, *extra: str) -> int:
    # The sweep reads twenty mailboxes in one request; one at a time lets four show what an interruption leaves.
    monkeypatch.setattr("azure_tenant_audit.collectors.mailbox_forwarding.GRAPH_BATCH_CHUNK_SIZE", 1)
    collector = MailboxForwardingCollector()

    class _Answered:
        name = collector.name

        def run(self, context: dict[str, Any]) -> Any:
            return collector.run({**context, "client": graph})

    return run_scripted(monkeypatch, tmp_path, {"mailbox_forwarding": _Answered()}, "mailbox_forwarding", *extra, run_name="resume")


def test_an_interrupted_mailbox_sweep_is_continued_after_its_last_finished_mailbox(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    with pytest.raises(KeyboardInterrupt):
        _sweep(monkeypatch, tmp_path, _Mailboxes(stop_at="u4"))
    run_dir = _run_dir(tmp_path)
    kept = run_dir / "checkpoints" / "mailbox_forwarding-progress.jsonl"
    rows = [json.loads(line) for line in kept.read_text(encoding="utf-8").splitlines() if line]
    assert [row["key"] for row in rows] == ["u1", "u3"], "a mailbox that was not read in full is not finished"
    with kept.open("a", encoding="utf-8") as handle:
        handle.write('\n{"key": "u4", "ts_utc": "20')  # the line a killed process was writing

    graph = _Mailboxes()
    assert _sweep(monkeypatch, tmp_path, graph, "--resume-from", str(run_dir)) == 0

    assert graph.read == ["u2", "u4"]
    rules = load(run_dir / "raw" / "mailbox_forwarding.json")["messageRules"]["value"]
    assert [row["rule_id"] for row in rules] == ["rule-u1", "rule-u2", "rule-u3", "rule-u4"]
    assert {row["name"] for row in load(run_dir / "coverage.json")} >= {f"messageRules:u{number}" for number in range(1, 5)}
    # The run is as old as its oldest evidence, and what was kept is no evidence of its own any more.
    state = load(run_dir / "checkpoints" / "checkpoint-state.json")["collectors"]["mailbox_forwarding"]
    assert state["collected_at"] == load(run_dir / "run-manifest.json")["created_utc"] == rows[0]["ts_utc"]
    assert not kept.exists()


@pytest.mark.parametrize("path", ["/users", "/domains"])
def test_a_sweep_that_cannot_start_keeps_the_stored_mailboxes_for_the_next_resume(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, path: str
) -> None:
    with pytest.raises(KeyboardInterrupt):
        _sweep(monkeypatch, tmp_path, _Mailboxes(stop_at="u4"))
    run_dir = _run_dir(tmp_path)
    graph = _Mailboxes()
    answer = graph.get_all

    def refused(asked: str, **options: Any) -> list[dict[str, Any]]:
        if asked == path:
            raise GraphError("unavailable", status=503)
        return answer(asked, **options)

    graph.get_all = refused  # type: ignore[method-assign]
    assert _sweep(monkeypatch, tmp_path, graph, "--resume-from", str(run_dir)) == 1

    graph = _Mailboxes()
    assert _sweep(monkeypatch, tmp_path, graph, "--resume-from", str(run_dir)) == 0
    assert graph.read == ["u2", "u4"]
    assert not list((run_dir / "checkpoints").glob("*-progress.jsonl"))


def test_the_first_checkpoint_of_a_resumed_sweep_already_names_the_age_of_its_mailboxes(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from azure_tenant_audit.output import AuditWriter

    with pytest.raises(KeyboardInterrupt):
        _sweep(monkeypatch, tmp_path, _Mailboxes(stop_at="u4"))
    run_dir = _run_dir(tmp_path)
    kept = run_dir / "checkpoints" / "mailbox_forwarding-progress.jsonl"
    oldest = min(json.loads(line)["ts_utc"] for line in kept.read_text(encoding="utf-8").splitlines() if line)

    def stopped(*_: Any) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(AuditWriter, "discard_unreferenced_chunks", stopped)
    with pytest.raises(KeyboardInterrupt):
        _sweep(monkeypatch, tmp_path, _Mailboxes(), "--resume-from", str(run_dir))
    state = load(run_dir / "checkpoints" / "checkpoint-state.json")["collectors"]["mailbox_forwarding"]
    assert state["collected_at"] == oldest


def test_a_kept_mailbox_is_read_again_when_what_it_was_judged_with_changed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    with pytest.raises(KeyboardInterrupt):
        _sweep(monkeypatch, tmp_path, _Mailboxes(stop_at="u4"))

    graph = _Mailboxes(domains=("x.test", "else.test"))
    assert _sweep(monkeypatch, tmp_path, graph, "--resume-from", str(_run_dir(tmp_path))) == 0

    assert graph.read == ["u1", "u2", "u3", "u4"]


def test_a_finished_run_holds_no_items_of_an_interrupted_collector(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    with pytest.raises(KeyboardInterrupt):
        _sweep(monkeypatch, tmp_path, _Mailboxes(stop_at="u4"))
    run_dir = _run_dir(tmp_path)

    registry = {"licensing": Scripted("licensing", ok_step("licensing", {"subscribedSkus": {"value": []}}))}
    assert run_scripted(monkeypatch, tmp_path, registry, "licensing", "--resume-from", str(run_dir), run_name="resume") == 0

    assert not list((run_dir / "checkpoints").glob("*-progress.jsonl"))
