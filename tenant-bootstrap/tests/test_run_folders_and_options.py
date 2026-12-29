"""The lab wrappers check their options before any seeding and keep the evidence of each run in its own folder."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from test_tenant_guards import (  # noqa: F401
    LAB_TENANT,
    OTHER_TENANT,
    ROOT,
    lab_config,
    load_module,
    pwsh_step,
    verify_lab,
)

REPO = ROOT.parent
SEED_WRAPPERS = ("run-bootstrap-azurecli.sh", "run-enterprise-lab-max.sh")
READER_APP = ("--client-id", "app", "--certificate-path", "/keys/reader.pem", "--certificate-thumbprint", "AB12")
AUDIT_READER_APP = tuple(value.replace("--", "--audit-") for value in READER_APP)
PASSWORD_CANARY = "constructed-password-canary"

# Stands in for the audit: the engine's own writer makes the run folder, then an unrelated run gets a newer one.
FAKE_AUDIT = """
import argparse, os, sys
from pathlib import Path
sys.path.insert(0, os.environ["ENGINE_SRC"])
from azure_tenant_audit.output import AuditWriter
parser = argparse.ArgumentParser()
for name in ("out", "tenant-name", "run-name"):
    parser.add_argument(f"--{name}")
args = parser.parse_known_args()[0]
writer = AuditWriter(Path(args.out), tenant_name=args.tenant_name, run_name=args.run_name, require_new_run=True)
(writer.run_dir / "summary.md").write_text("summary of this run")
other = Path(args.out) / "other-tenant-newer"
other.mkdir()
(other / "summary.md").write_text("summary of another run")
os.utime(other, (4102444800, 4102444800))
"""


def _executable(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    path.chmod(0o755)
    return path


class Kit:
    """A throwaway copy of the kit whose python3 notes each command line before it runs."""

    def __init__(self, tmp_path: Path) -> None:
        self.root, self.tmp, self.log = tmp_path / "kit" / "tenant-bootstrap", tmp_path, tmp_path / "commands.log"
        shutil.copytree(ROOT, self.root, ignore=shutil.ignore_patterns(
            "runs", "audit-output", ".secrets", "fixture-output", "__pycache__", "tests", "vendor"))
        _executable(tmp_path / "bin" / "python3", f'#!/bin/sh\nprintf "%s\\n" "$*" >> "{self.log}"\nexec "{sys.executable}" "$@"\n')
        fake_audit = tmp_path / "fake_audit.py"
        fake_audit.write_text(FAKE_AUDIT, encoding="utf-8")
        audit_python = _executable(tmp_path / "bin" / "audit-python", f'#!/bin/sh\nexec "{sys.executable}" "{fake_audit}" "$@"\n')
        self.env = {"PATH": f"{tmp_path / 'bin'}:/usr/bin:/bin", "HOME": str(tmp_path / "home"), "PYTHON_BIN": str(audit_python),
                    "ENGINE_SRC": str(REPO / "src"), "AUDITEX_M365_HOME": str(tmp_path / "m365-home")}

    def run(self, script: str, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(["bash", str(self.root / script), *args], cwd=self.tmp, env=self.env,
                              capture_output=True, text=True, timeout=300, check=False)

    def commands(self, script: str) -> list[str]:
        lines = self.log.read_text(encoding="utf-8").splitlines() if self.log.exists() else []
        return [line for line in lines if script in line and "--validate-only" not in line]


@pytest.fixture
def kit(tmp_path: Path) -> Kit:
    return Kit(tmp_path)


# ---- one run directory for seeding and verification ---------------------------------------------------------------


def test_seeding_and_verification_use_the_same_folders_with_a_config_from_elsewhere(kit, replay):
    outside = kit.tmp / "configs"
    outside.mkdir()
    config = lab_config(outside, LAB_TENANT)
    old = {"runName": "old", "tenantId": OTHER_TENANT, "devices": {"mdmArtifact": "/old/mdm.json"}}
    stale = [folder / name for folder in (outside / "runs" / "lab-workload", kit.root / "runs" / "lab")
             for name in ("workload-seed-az-manifest.json", "exchange-baseline-manifest.json")]
    for path in stale:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(old), encoding="utf-8")

    proc = kit.run("run-bootstrap-azurecli.sh", "--dry-run", "--skip-audit", "--config", str(config), "--run-name", "lab")

    assert proc.returncode == 0, proc.stdout + proc.stderr
    runs = kit.root / "runs"
    artifacts = json.loads((runs / "lab" / "population-verification-manifest.json").read_text(encoding="utf-8"))["artifacts"]
    expected = {"identityManifest": "lab-identity", "workloadManifest": "lab-workload", "exchangeManifest": "lab-workload",
                "policyArtifactManifest": "lab-workload", "scenarioManifest": "lab-workload", "mdmManifest": "lab-workload"}
    assert {name: Path(artifacts[name]).parent for name in expected} == {name: runs / folder for name, folder in expected.items()}
    assert json.loads(Path(artifacts["workloadManifest"]).read_text(encoding="utf-8"))["runName"] == "lab-workload"
    assert sorted(path.name for path in (outside / "runs").iterdir()) == ["lab-workload"]  # only the old one
    seed = replay._bootstrap_seed_provenance(runs / "lab")
    for stage in ("identity", "workload"):
        assert seed[stage]["tenantId"] == LAB_TENANT
        assert Path(seed[stage]["manifest_path"]).parent == runs / f"lab-{stage}"


def test_the_largest_lab_names_the_folder_of_each_seeder(kit, replay):
    proc = kit.run("run-enterprise-lab-max.sh", "--run-name", "max", "--skip-verify")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    for script, stage in (("identity_seed_az.py", "identity"), ("seed-workload-az.py", "workload")):
        (command,) = kit.commands(script)
        assert f"--run-dir {kit.root / 'runs' / f'max-{stage}'}" in command
    run = kit.root / "runs" / "max"
    parent = json.loads((run / "run-manifest.json").read_text(encoding="utf-8"))
    seed = replay._bootstrap_seed_provenance(run)
    assert seed["identity"]["runName"] == "max-identity" and seed["workload"]["runName"] == "max-workload"

    proc = kit.run("run-enterprise-lab-max.sh", "--run-name", "max", "--skip-identity", "--skip-workload", "--skip-verify")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    new_parent = json.loads((run / "run-manifest.json").read_text(encoding="utf-8"))
    assert new_parent["bootstrapRunId"] != parent["bootstrapRunId"]
    assert replay._bootstrap_seed_provenance(run) is None


def test_the_verifier_reads_the_plans_of_the_workload_folder_and_not_older_ones(verify_lab, tmp_path):  # noqa: F811
    names = [f"artifacts.{name}" for name in ("exchangePolicies", "entraPolicies", "intunePolicies", "scenarioEvents")]
    checks, _ = verify_lab.run()  # these plans lie in the run folder itself and are complete
    assert {checks[name] for name in names} == {"pass"}

    run_dir = getattr(verify_lab, "run_dir", tmp_path)  # the fixture may name its own run folder
    current = run_dir.with_name(f"{run_dir.name}-workload")
    current.mkdir()
    (current / "enterprise-policy-artifact-plan.json").write_text(
        json.dumps({"counts": {"exchange": 1, "entra": 1, "intune": 1}}), encoding="utf-8")
    checks, _ = verify_lab.run()
    assert {checks[name] for name in names[:3]} == {"fail"}
    assert checks["artifacts.scenarioEvents"] == "warn"  # this run wrote none, so the older plan is no evidence


def test_verifier_withholds_cloud_pc_and_artifact_plans_from_another_invocation(verify_lab):  # noqa: F811
    verify_lab.cloud_pc(bootstrapRunId="old-invocation")
    run_dir = verify_lab.run_dir
    sibling = run_dir.with_name(f"{run_dir.name}-workload")
    parent = {"startedAt": "2026-12-28T10:00:00Z", "bootstrapRunId": "current-invocation", "tenantId": LAB_TENANT}
    (run_dir / "run-manifest.json").write_text(json.dumps(parent), encoding="utf-8")
    plans = verify_lab.plans
    (sibling / "enterprise-policy-artifact-plan.json").write_text(json.dumps({"counts": plans["policies"]}), encoding="utf-8")
    (sibling / "enterprise-scenario-plan.json").write_text(json.dumps({"plannedEvents": [{}] * plans["events"]}), encoding="utf-8")

    manifest, _ = verify_lab.run_manifest()
    checks = {check["name"]: check for check in manifest["checks"]}
    assert checks["devices.managed"]["status"] == "warn"
    assert checks["artifacts.exchangePolicies"]["status"] == checks["artifacts.scenarioEvents"]["status"] == "warn"
    assert manifest["artifacts"]["workloadManifest"] == manifest["artifacts"]["policyArtifactManifest"] == ""


# ---- options are checked before the identity step -----------------------------------------------------------------


@pytest.mark.parametrize("wrapper", SEED_WRAPPERS)
@pytest.mark.parametrize(("options", "message"), [
    (("--steps", "teams,nonsense"), "unknown step(s): nonsense"),
    (("--days", "many"), "--days"),
    (("--days", "-5"), "--days must be zero or more"),
    (("--interactive-workload",), "--interactive requires --client-id"),
])
def test_bad_workload_options_stop_before_the_identities_are_seeded(kit, wrapper, options, message):
    dry_run = ("--dry-run", "--skip-audit") if wrapper == SEED_WRAPPERS[0] else ()
    proc = kit.run(wrapper, *dry_run, "--run-name", "bad", *options)
    assert proc.returncode == 2 and message in proc.stderr
    assert kit.commands("identity_seed_az.py") == kit.commands("seed-workload-az.py") == []
    assert not (kit.root / "runs" / "bad-identity").exists() and not (kit.root / "runs" / "bad-workload").exists()


@pytest.mark.parametrize("wrapper", SEED_WRAPPERS)
def test_a_skipped_workload_step_does_not_check_its_options(kit, wrapper):
    dry_run = ("--dry-run", "--skip-audit") if wrapper == SEED_WRAPPERS[0] else ()
    proc = kit.run(wrapper, *dry_run, "--run-name", "skip", "--skip-workload", "--skip-verify", "--steps", "nonsense", "--days", "-5")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert len(kit.commands("identity_seed_az.py")) == 1


# ---- the audit reads Exchange through exchange_policy -------------------------------------------------------------


def _collectors(text: str) -> set[str]:
    words = text.split()
    return set(words[words.index("--collectors") + 1].replace("\\", "").split(","))


@pytest.mark.parametrize(("wrapper", "options"), [
    ("run-bootstrap-azurecli.sh", ("--skip-identity", "--skip-workload", "--skip-verify", *AUDIT_READER_APP)),
    ("scripts/run-enterprise-audit.sh", ("--skip-bootstrap", *AUDIT_READER_APP)),
    ("scripts/run-auditor.sh", ("--tenant-id", LAB_TENANT, *READER_APP)),
    ("scripts/run-audit-collector.sh", ("--tenant-id", LAB_TENANT, *READER_APP)),
])
def test_the_default_audit_selects_the_exchange_policy_collector(kit, wrapper, options):
    proc = kit.run(wrapper, "--dry-run", "--run-name", "audit", *options)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    command = next(line for line in proc.stdout.splitlines() if " azure_tenant_audit " in line)
    assert "exchange_policy" in _collectors(command) and "exchange" not in _collectors(command)
    assert "include-exchange" not in proc.stdout + proc.stderr


def test_the_powershell_evidence_step_selects_the_exchange_policy_collector(pwsh_step, tmp_path):  # noqa: F811
    argv = tmp_path / "argv"
    bash = _executable(tmp_path / "bin" / "bash", f'#!/bin/sh\nprintf "%s " "$@" > "{argv}"\n')
    result = pwsh_step(
        "09-collect-evidence.ps1",
        {"AuditClientId": "app", "AuditCertificatePath": "/keys/reader.pem", "AuditCertificateThumbprint": "AB12",
         "AuditRoot": os.path.relpath(tmp_path / "evidence", ROOT)}, PATH=f"{bash.parent}:{os.environ['PATH']}")
    assert result["error"] == ""
    passed = argv.read_text(encoding="utf-8")
    assert "exchange_policy" in _collectors(passed) and "exchange" not in _collectors(passed)
    assert "--include-exchange" not in passed


# ---- inspection opens the folder of this audit --------------------------------------------------------------------


@pytest.mark.parametrize(("wrapper", "options", "run_folder"), [
    ("scripts/run-enterprise-audit.sh", ("--skip-bootstrap", "--tenant-name", "Lab Tenant", "--tenant-id", LAB_TENANT, *AUDIT_READER_APP),
     "Lab Tenant-mine-evidence"),
    ("scripts/run-auditor.sh", ("--tenant-name", "Lab Tenant", "--tenant-id", LAB_TENANT, *READER_APP), "Lab Tenant-mine"),
])
def test_inspection_opens_the_run_folder_and_not_a_newer_one(kit, wrapper, options, run_folder):
    out = kit.tmp / "evidence"
    proc = kit.run(wrapper, "--run-name", "mine", "--out", str(out), "--inspect", *options)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert f"AUDIT EVIDENCE DIR: {out / run_folder}" in proc.stdout.splitlines()
    assert "summary of this run" in proc.stdout and "another run" not in proc.stdout
    if "enterprise" in wrapper:
        assert f"audit run dir: {out / run_folder}" in proc.stdout.splitlines()


# ---- run-bootstrap.ps1 --------------------------------------------------------------------------------------------


@pytest.fixture
def run_bootstrap_ps1(tmp_path):
    pwsh = shutil.which("pwsh")
    if not pwsh:
        pytest.skip("pwsh is not installed")
    kit = tmp_path / "kit"
    for folder in ("scripts", "policies"):
        shutil.copytree(ROOT / folder, kit / folder, ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copy(ROOT / "run-bootstrap.ps1", kit)
    config = lab_config(tmp_path, LAB_TENANT)

    def run(*options: str) -> tuple[subprocess.CompletedProcess, Path]:
        proc = subprocess.run([pwsh, "-NoProfile", "-NonInteractive", "-File", str(kit / "run-bootstrap.ps1"), "-ConfigPath", str(config),
                               "-RunName", "same", "-DryRun", *options], capture_output=True, text=True, timeout=300, check=False)
        return proc, kit / "runs" / "same"

    return run


def test_a_second_powershell_run_in_the_same_folder_starts_a_new_manifest(run_bootstrap_ps1):
    manifests = []
    for _ in range(2):
        proc, run_dir = run_bootstrap_ps1()
        assert proc.returncode == 0, proc.stdout + proc.stderr
        path = run_dir / "run-manifest.json"
        manifests.append(json.loads(path.read_text(encoding="utf-8")))
        path.write_text(json.dumps({**manifests[-1], "errors": 7}), encoding="utf-8")  # as if this run had failed
    first, second = manifests
    assert second["errors"] == 0 and second["startedAt"] != first["startedAt"]
    # All steps of the second run are there, and none of the first.
    assert [entry["message"] for entry in second["stepLog"]] == [entry["message"] for entry in first["stepLog"]]
    assert len({entry["step"] for entry in second["stepLog"]}) > 3
    assert not {entry["time"] for entry in first["stepLog"]} & {entry["time"] for entry in second["stepLog"]}


@pytest.mark.parametrize("sources", [("Env", "File"), ("File", "Env"), ("Env",), ("File",), ()])
def test_the_powershell_bootstrap_refuses_two_password_sources_before_any_step(run_bootstrap_ps1, sources):
    options = [word for source in sources for word in (f"-AuditCertificatePassword{source}", PASSWORD_CANARY)]
    proc, run_dir = run_bootstrap_ps1("-RunEvidence", *options)
    output = proc.stdout + proc.stderr
    assert PASSWORD_CANARY not in output
    if len(sources) == 2:
        assert proc.returncode != 0 and "only one of" in output and not run_dir.exists()
    else:
        assert proc.returncode == 0 and run_dir.exists(), output


# ---- replay of the known-bad fixtures -----------------------------------------------------------------------------


@pytest.fixture
def replay():
    return load_module(ROOT / "scripts" / "replay-known-bad-fixtures.py")


@pytest.mark.parametrize("clean", [(), ("--clean",)])
def test_a_fixture_named_twice_is_replayed_once(replay, tmp_path, capsys, clean):
    keys = [word for key in ("m365", "google", "m365") for word in ("--fixture", key)]
    assert replay.main([*keys, "--out", str(tmp_path / "out"), *clean]) == 0
    rows = json.loads(capsys.readouterr().out)["fixtures"]
    assert [row["fixture"] for row in rows] == ["m365", "google"]
    assert sorted(path for path in (tmp_path / "out").iterdir() if path.is_dir()) == sorted(Path(row["run_dir"]) for row in rows)


def _seed_run(runs: Path, *, layout: str = "beside", **changes: dict) -> Path:
    """Write what one bootstrap run leaves behind; ``changes`` alters the manifest of a stage."""
    run = runs / "lab"
    run.mkdir(parents=True)
    parent = {"runName": "lab", "tenantId": LAB_TENANT, "startedAt": "2026-12-28T10:00:00.800Z"}
    (run / "run-manifest.json").write_text(json.dumps(parent), encoding="utf-8")
    for stage in ("identity", "workload"):
        folder = runs / f"lab-{stage}" if layout == "beside" else run
        folder.mkdir(exist_ok=True)
        manifest = {
            "runName": f"lab-{stage}", "tenantId": LAB_TENANT, "status": "completed",
            "completedAt": "2026-12-28T10:01:00Z", **changes.get(stage, {}),
        }
        (folder / f"{stage}-seed-az-manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return run


@pytest.mark.parametrize("layout", ["beside", "inside"])
def test_seed_provenance_is_found_beside_and_inside_the_run_folder(replay, tmp_path, layout):
    run = _seed_run(tmp_path / "runs", layout=layout)
    seed = replay._bootstrap_seed_provenance(run)
    assert (seed["identity"]["runName"], seed["workload"]["runName"]) == ("lab-identity", "lab-workload")
    for stage in ("identity", "workload"):
        folder = run if layout == "inside" else tmp_path / "runs" / f"lab-{stage}"
        assert Path(seed[stage]["manifest_path"]).parent == folder


@pytest.mark.parametrize("layout", ["beside", "inside"])
@pytest.mark.parametrize("change", [{"runName": "older-workload"}, {"tenantId": OTHER_TENANT}, {"runName": None}])
def test_seed_provenance_of_another_run_or_tenant_is_left_out(replay, tmp_path, capsys, layout, change):
    seed = replay._bootstrap_seed_provenance(_seed_run(tmp_path / "runs", layout=layout, workload=change))
    assert "identity" in seed and "workload" not in seed
    assert "ignored" in capsys.readouterr().err


def test_the_seed_manifest_of_the_seeder_folder_wins_over_one_in_the_run_folder(replay, tmp_path):
    run = _seed_run(tmp_path / "runs", layout="inside", workload={"completedAt": "2026-12-28T10:00:00.123Z"})
    current = tmp_path / "runs" / "lab-workload"
    current.mkdir()
    assert "workload" not in replay._bootstrap_seed_provenance(run)  # the seeder left no manifest in its own folder
    manifest = {"runName": "lab-workload", "tenantId": LAB_TENANT, "completedAt": "2026-12-28T10:02:00Z"}
    (current / "workload-seed-az-manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    assert replay._bootstrap_seed_provenance(run)["workload"]["completedAt"] == manifest["completedAt"]


@pytest.mark.parametrize("missing", [None, "runName", "tenantId", "startedAt"])
def test_sibling_seed_provenance_requires_parent_run_identity_and_start(replay, tmp_path, missing):
    run = _seed_run(tmp_path / "runs", identity={"tenantId": OTHER_TENANT}, workload={"tenantId": OTHER_TENANT})
    parent_path = run / "run-manifest.json"
    if missing is None:
        parent_path.unlink()
    else:
        parent = json.loads(parent_path.read_text(encoding="utf-8"))
        parent["tenantId"] = OTHER_TENANT
        parent.pop(missing)
        parent_path.write_text(json.dumps(parent), encoding="utf-8")
    assert replay._bootstrap_seed_provenance(run) is None


@pytest.mark.parametrize("completed_at", ["2026-12-28T10:00:00.123Z", "invalid", None])
def test_seed_provenance_requires_a_completion_since_the_parent_started(replay, tmp_path, completed_at):
    run = _seed_run(tmp_path / "runs", workload={"completedAt": completed_at})
    seed = replay._bootstrap_seed_provenance(run)
    assert "identity" in seed and "workload" not in seed


def test_seed_provenance_leaves_out_a_stage_the_bootstrap_skipped(replay, tmp_path):
    run = _seed_run(tmp_path / "runs")
    parent_path = run / "run-manifest.json"
    parent = json.loads(parent_path.read_text(encoding="utf-8"))
    parent["components"] = {"identityStatus": "completed", "workloadStatus": "skipped"}
    parent_path.write_text(json.dumps(parent), encoding="utf-8")
    seed = replay._bootstrap_seed_provenance(run)
    assert "identity" in seed and "workload" not in seed


def test_replay_excludes_seed_manifest_from_a_different_invocation(replay, tmp_path):
    run = _seed_run(tmp_path / "runs", identity={"bootstrapRunId": "current"}, workload={"bootstrapRunId": "old"})
    parent_path = run / "run-manifest.json"
    parent = json.loads(parent_path.read_text(encoding="utf-8"))
    parent["bootstrapRunId"] = "current"
    parent_path.write_text(json.dumps(parent), encoding="utf-8")
    seed = replay._bootstrap_seed_provenance(run)
    assert "identity" in seed and "workload" not in seed


def test_direct_seed_provenance_can_be_read_without_a_parent_manifest(replay, tmp_path):
    run = _seed_run(tmp_path / "runs", layout="inside")
    (run / "run-manifest.json").unlink()
    seed = replay._bootstrap_seed_provenance(run)
    assert "identity" in seed and "workload" in seed


def test_seed_manifests_that_contradict_each_other_are_both_left_out(replay, tmp_path):
    run = _seed_run(tmp_path / "runs", layout="inside", workload={"tenantId": OTHER_TENANT})
    (run / "run-manifest.json").unlink()  # nothing says which of the two belongs to this run
    assert replay._bootstrap_seed_provenance(run) is None


def test_the_bundles_keep_only_the_permitted_seed_provenance(replay, tmp_path, capsys):
    run = _seed_run(tmp_path / "runs", identity={"teamIds": ["not-an-identity-field"], "plannedUsers": 4})
    assert replay.main(["--out", str(tmp_path / "out"), "--bootstrap-run-dir", str(run)]) == 0
    for row in json.loads(capsys.readouterr().out)["fixtures"]:
        manifest = json.loads(Path(row["run_manifest_path"]).read_text(encoding="utf-8"))
        seed = manifest["fixture_provenance"]["bootstrap_seed"]
        assert seed["identity"]["plannedUsers"] == 4 and "teamIds" not in seed["identity"]
        # The bundle names the seed files and holds no local path.
        assert seed["run_dir"] == "lab" and seed["identity"]["manifest_path"] == "identity-seed-az-manifest.json"
        assert str(tmp_path) not in json.dumps(manifest["fixture_provenance"])
