#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import shutil
import sys
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

SCRIPT_PATH = Path(__file__).resolve()
TENANT_BOOTSTRAP_ROOT = SCRIPT_PATH.parents[1]
REPO_ROOT = SCRIPT_PATH.parents[2]
SRC_ROOT = REPO_ROOT / "src"

for candidate in (SRC_ROOT, REPO_ROOT):
    text = str(candidate)
    if text not in sys.path:
        sys.path.insert(0, text)

from auditex.google_workspace.run import run_google_offline  # noqa: E402
from azure_tenant_audit.cli import run_offline  # noqa: E402


def _now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class FixtureReplaySpec:
    key: str
    tenant_name: str
    run_name: str
    sample_path: Path
    provider: str
    domain: str | None = None
    customer_id: str | None = None
    auditor_profile: str = "global-reader"
    plane: str = "inventory"


FIXTURE_SPECS: dict[str, FixtureReplaySpec] = {
    "m365": FixtureReplaySpec(
        key="m365",
        tenant_name="contoso",
        run_name="known-bad",
        sample_path=REPO_ROOT / "examples" / "sample_audit_bundle" / "known_bad_result.json",
        provider="m365",
    ),
    "google": FixtureReplaySpec(
        key="google",
        tenant_name="Example",
        run_name="google-known-bad",
        sample_path=REPO_ROOT / "examples" / "google_workspace_sample.json",
        provider="google_workspace",
        domain="example.com",
        customer_id="C123",
    ),
}


def _load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _fixture_provenance(path: Path) -> dict[str, Any]:
    payload = _load_json(path)
    fixture_provenance = payload.get("_fixture_provenance")
    return dict(fixture_provenance) if isinstance(fixture_provenance, dict) else {}


def _same_text(left: Any, right: Any) -> bool:
    return str(left or "").lower() == str(right or "").lower()


def _manifest_time(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        stamp = datetime.fromisoformat(value)
    except ValueError:
        return None
    return stamp if stamp.tzinfo is not None else None


def _seed_manifests(run_dir: Path) -> dict[str, tuple[Path, dict[str, Any]]]:
    """The identity and workload seed manifests of one bootstrap run, by stage.

    A sibling folder can survive a bootstrap that reuses the same run name. Its manifest needs a matching run and tenant
    from the parent manifest, and a completion time from that run. Direct manifests can still be read from a legacy run
    folder, where the seeder has no sibling folder. When the selected seed manifests disagree, neither is used.
    """
    run_manifest = run_dir / "run-manifest.json"
    parent = _load_json(run_manifest) if run_manifest.exists() else {}
    parent_run, parent_tenant = parent.get("runName"), parent.get("tenantId")
    started_at = _manifest_time(parent.get("startedAt"))
    bootstrap_run_id = parent.get("bootstrapRunId")
    components = parent.get("components")
    steps = parent.get("steps")
    found: dict[str, tuple[Path, dict[str, Any]]] = {}
    runs: dict[str, str] = {}
    for stage in ("identity", "workload"):
        name = f"{stage}-seed-az-manifest.json"
        beside = run_dir.parent / f"{run_dir.name}-{stage}"
        path = (beside if beside.is_dir() else run_dir) / name
        if not path.exists():
            continue
        if path.parent == beside and not (parent_run and parent_tenant and started_at is not None):
            print(f"seed manifest ignored, the parent run identity or start time is missing: {path}", file=sys.stderr)
            continue
        skipped = isinstance(steps, dict) and steps.get(f"skip{stage.capitalize()}") is True
        if skipped or (isinstance(components, dict) and components.get(f"{stage}Status") == "skipped"):
            print(f"seed manifest ignored, the parent run skipped the stage: {path}", file=sys.stderr)
            continue
        manifest = _load_json(path)
        run = str(manifest.get("runName") or "").removesuffix(f"-{stage}")
        tenant = manifest.get("tenantId")
        if not run or not tenant or run != (parent_run or run) or not _same_text(tenant, parent_tenant or tenant):
            print(f"seed manifest ignored, it belongs to another run or tenant: {path}", file=sys.stderr)
            continue
        if bootstrap_run_id and manifest.get("bootstrapRunId") != bootstrap_run_id:
            print(f"seed manifest ignored, it belongs to another bootstrap invocation: {path}", file=sys.stderr)
            continue
        if started_at is not None:
            completed_at = _manifest_time(manifest.get("completedAt"))
            if completed_at is None or completed_at < started_at:
                print(f"seed manifest ignored, it has no completion time from the current run: {path}", file=sys.stderr)
                continue
        found[stage], runs[stage] = (path, manifest), run
    if len(found) == 2:
        tenants = [manifest.get("tenantId") for _, manifest in found.values()]
        if runs["identity"] != runs["workload"] or not _same_text(*tenants):
            print("seed manifests ignored, they belong to different runs or tenants", file=sys.stderr)
            return {}
    return found


def _bootstrap_seed_provenance(run_dir: Path | None) -> dict[str, Any] | None:
    if run_dir is None:
        return None
    resolved = run_dir.expanduser().resolve()
    manifests = _seed_manifests(resolved)
    payload: dict[str, Any] = {"run_dir": str(resolved)}
    if "identity" in manifests:
        identity_manifest, identity = manifests["identity"]
        payload["identity"] = {
            "manifest_path": str(identity_manifest),
            "runName": identity.get("runName"),
            "tenantId": identity.get("tenantId"),
            "tenantDomain": identity.get("tenantDomain"),
            "plannedUsers": identity.get("plannedUsers"),
            "plannedStaticGroups": identity.get("plannedStaticGroups"),
            "plannedDynamicGroups": identity.get("plannedDynamicGroups"),
            "status": identity.get("status"),
            "completedAt": identity.get("completedAt"),
        }
    if "workload" in manifests:
        workload_manifest, workload = manifests["workload"]
        payload["workload"] = {
            "manifest_path": str(workload_manifest),
            "runName": workload.get("runName"),
            "tenantId": workload.get("tenantId"),
            "tenantDomain": workload.get("tenantDomain"),
            "steps": workload.get("steps"),
            "teamIds": workload.get("teamIds"),
            "status": workload.get("status"),
            "completedAt": workload.get("completedAt"),
        }
    return payload if len(payload) > 1 else None


def _run_dir(base_out: Path, spec: FixtureReplaySpec) -> Path:
    return base_out / f"{spec.tenant_name}-{spec.run_name}"


def _replay_fixture(spec: FixtureReplaySpec, *, out_dir: Path, clean: bool, bootstrap_run_dir: Path | None) -> dict[str, Any]:
    sample_path = spec.sample_path.resolve()
    if not sample_path.exists():
        raise FileNotFoundError(f"fixture sample not found: {sample_path}")

    run_dir = _run_dir(out_dir, spec)
    if run_dir.exists():
        if not clean:
            raise FileExistsError(f"fixture replay output already exists: {run_dir}")
        shutil.rmtree(run_dir)

    bootstrap_seed = _bootstrap_seed_provenance(bootstrap_run_dir)
    fixture_override = {"bootstrap_seed": bootstrap_seed} if bootstrap_seed else None

    if spec.provider == "m365":
        rc = run_offline(
            sample_path=sample_path,
            out=out_dir,
            tenant_name=spec.tenant_name,
            run_name=spec.run_name,
            auditor_profile=spec.auditor_profile,
            plane=spec.plane,
            fixture_provenance_override=fixture_override,
        )
    else:
        rc = run_google_offline(
            sample_path=sample_path,
            out=out_dir,
            tenant_name=spec.tenant_name,
            run_name=spec.run_name,
            domain=spec.domain,
            customer_id=spec.customer_id,
            fixture_provenance_override=fixture_override,
        )
    if rc != 0:
        raise RuntimeError(f"{spec.key} fixture replay failed with exit code {rc}")

    manifest = _load_json(run_dir / "run-manifest.json")
    report_pack = _load_json(run_dir / "reports" / "report-pack.json")
    validation = _load_json(run_dir / "validation.json")
    fixture_provenance = _fixture_provenance(sample_path)
    if bootstrap_seed:
        fixture_provenance["bootstrap_seed"] = bootstrap_seed
    return {
        "fixture": spec.key,
        "provider": spec.provider,
        "sample_path": str(sample_path),
        "run_dir": str(run_dir),
        "run_manifest_path": str(run_dir / "run-manifest.json"),
        "report_pack_path": str(run_dir / "reports" / "report-pack.json"),
        "validation_path": str(run_dir / "validation.json"),
        "contract_status": manifest.get("contract_status"),
        "validation_valid": bool(validation.get("valid")),
        "finding_count": int(report_pack.get("summary", {}).get("finding_count") or 0),
        "fixture_provenance": fixture_provenance,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Replay shipped known-bad fixtures into validated offline Auditex bundles.")
    parser.add_argument(
        "--fixture",
        action="append",
        choices=sorted(FIXTURE_SPECS),
        dest="fixtures",
        help="Fixture key to replay. Repeat for more than one; a key given twice counts once. Defaults to all known fixtures.",
    )
    parser.add_argument(
        "--bootstrap-run-dir",
        default=None,
        help="Optional tenant-bootstrap run directory. Attach its seed manifests as fixture provenance. The sibling -identity "
        "and -workload folders require a parent run-manifest.json with a matching run, tenant and start time.",
    )
    parser.add_argument(
        "--out",
        default=str(TENANT_BOOTSTRAP_ROOT / "fixture-output"),
        help="Output directory for replayed bundles and manifest.",
    )
    parser.add_argument(
        "--manifest-name",
        default="known-bad-fixture-replay.json",
        help="Manifest filename written under --out.",
    )
    parser.add_argument(
        "--clean",
        action="store_true",
        help="Remove existing replayed run directories before regenerating them.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    selected = list(dict.fromkeys(args.fixtures or FIXTURE_SPECS))  # each fixture has one output folder
    out_dir = Path(args.out).expanduser().resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    bootstrap_run_dir = Path(args.bootstrap_run_dir).expanduser().resolve() if args.bootstrap_run_dir else None

    replay_rows = [
        _replay_fixture(FIXTURE_SPECS[key], out_dir=out_dir, clean=args.clean, bootstrap_run_dir=bootstrap_run_dir)
        for key in selected
    ]
    manifest = {
        "kind": "known_bad_fixture_replay",
        "generated_utc": _now_iso(),
        "tenant_bootstrap_root": str(TENANT_BOOTSTRAP_ROOT),
        "repo_root": str(REPO_ROOT),
        "bootstrap_run_dir": str(bootstrap_run_dir) if bootstrap_run_dir is not None else None,
        "fixtures": replay_rows,
    }
    manifest_path = out_dir / args.manifest_name
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
