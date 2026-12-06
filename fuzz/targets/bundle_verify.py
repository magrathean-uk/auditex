"""Run bundle verification of a mutated bundle directory.

A template bundle is built once per process by an offline replay of a small shipped sample. Each input is an edit stream
applied to a fresh copy: byte flips, truncation, deletion, JSON structure edits, extra files, symlinks and file swaps.
Then, inside the sandbox: `bundle_integrity.verify_bundle_hashes` and the `auditex.run_bundle.RunBundle` readers (one input in
four also recomputes the full validation, `contracts.build_validation_report(read_only=True)`, through
`RunBundle.recomputed_validation`).

Expected exceptions: `UnsafeRunFileError` (a run file the reader refuses). The checks themselves must not raise.
Oracles: an uncaught exception, a hang, a write outside the sandbox, a network attempt, and one consistency rule:
when `bundle-hashes.json` and `run-manifest.json` are untouched, a change to any file the manifest lists must not verify.
"""
from __future__ import annotations

import json
import shutil
import tempfile
from pathlib import Path
from typing import Any

from fuzz import common

common.bootstrap()

from auditex.run_bundle import RunBundle  # noqa: E402
from azure_tenant_audit.bundle_integrity import verify_bundle_hashes  # noqa: E402
from azure_tenant_audit.run_files import UnsafeRunFileError  # noqa: E402
from fuzz import seeds  # noqa: E402
from fuzz.targets import offline_replay  # noqa: E402

NAME = "bundle_verify"
EXPECTED: tuple[type[BaseException], ...] = (UnsafeRunFileError,)
_KEEP = ("bundle-hashes.json", "run-manifest.json")
_EXTRA_NAMES = ("extra.json", "normalized/extra.json", "findings/extra.json", "reports/report-pack.json.bak",
                "index/evidence.sqlite-wal", "index/evidence.sqlite-journal", "raw/extra.json", ".hidden",
                "operator-inputs/extra.txt", "bundle-hashes.json.tmp")
TIMEOUT = 120
_template: Path | None = None
_files: list[str] = []
_listed: set[str] = set()
_original: dict[str, bytes] = {}


def setup() -> None:
    """Build the template bundle (once) in a directory that lives until the process ends."""
    global _template, _files, _listed, _original
    if _template is not None:
        return
    holder = Path(tempfile.mkdtemp(prefix="auditex-fuzz-template-", dir=None)).resolve()
    sample = seeds.m365_documents()[7]  # known_bad_result.json: forwarding, exchange policy, DNS, app credentials
    sample_path = holder / "sample.json"
    sample_path.write_text(json.dumps(sample), encoding="utf-8")
    holder.chmod(0o700)
    sample_path.chmod(0o600)
    code = offline_replay.replay(sample, sample_path, holder / "runs")
    run = holder / "runs" / f"{offline_replay.TENANT}-{offline_replay.RUN_NAME}"
    if code not in (0, 1) or not run.is_dir():
        raise RuntimeError(f"template replay failed with exit code {code}")
    status = verify_bundle_hashes(run).get("status")
    if status != "verified":
        raise RuntimeError(f"template bundle does not verify: {status}")
    _template = run
    _files = sorted(str(path.relative_to(run)) for path in run.rglob("*") if path.is_file())
    _original = {name: (run / name).read_bytes() for name in _files}
    manifest = json.loads(_original["bundle-hashes.json"])
    _listed = {str(item["path"]) for item in manifest.get("artifacts", []) if isinstance(item, dict) and "path" in item}


def _flip(prov: common.Provider, data: bytes) -> bytes:
    if not data:
        return bytes([prov.byte()])
    mutable = bytearray(data)
    for _ in range(1 + prov.below(4)):
        mutable[prov.below(len(mutable))] ^= 1 << prov.below(8)
    return bytes(mutable)


def _json_edit(prov: common.Provider, data: bytes) -> bytes:
    try:
        document = json.loads(data)
    except ValueError:
        return _flip(prov, data)
    common.mutate_tree(document, prov, 1 + prov.below(3))
    return json.dumps(document).encode("utf-8")


def _apply_edits(prov: common.Provider, run: Path) -> None:
    for _ in range(1 + prov.below(4)):
        name = prov.choice(_files)
        path = run / name
        op = prov.below(8)
        if op == 0 and path.is_file():
            path.write_bytes(_flip(prov, path.read_bytes()))
        elif op == 1 and path.is_file():
            path.write_bytes(path.read_bytes()[:prov.below(len(path.read_bytes()) + 1)])
        elif op == 2:
            path.unlink(missing_ok=True)
        elif op == 3 and path.is_file():
            path.write_bytes(_json_edit(prov, path.read_bytes()))
        elif op == 4:
            extra = run / prov.choice(_EXTRA_NAMES)
            extra.parent.mkdir(parents=True, exist_ok=True)
            extra.write_bytes(prov.take(prov.below(64)))
        elif op == 5:
            target = run / prov.choice(_files)
            path.unlink(missing_ok=True)
            path.symlink_to(target)
        elif op == 6 and path.is_file():
            other = run / prov.choice(_files)
            if other.is_file():
                one, two = path.read_bytes(), other.read_bytes()
                path.write_bytes(two)
                other.write_bytes(one)
        elif op == 7 and path.is_file():
            path.write_bytes(path.read_bytes() + prov.take(prov.below(32)))


def _readers(run: Path, full_validation: bool) -> None:
    bundle = RunBundle(run)
    readers = ["manifest", "summary", "diagnostics", "capability_matrix", "coverage_ledger", "validation", "findings",
               "report_pack", "action_plan", "metadata", "finding_rows", "blocker_rows", "proof_table_rows",
               "collector_coverage"]
    if full_validation:  # recomputing the whole validation costs about a second; one input in four pays for it
        readers.append("recomputed_validation")
    for reader in readers:
        try:
            getattr(bundle, reader)()
        except EXPECTED:
            continue


def _changed_listed(run: Path) -> bool:
    for name in _listed:
        path = run / name
        if path.is_symlink() or not path.is_file() or path.read_bytes() != _original.get(name):
            return True
    return False


def TestOneInput(data: bytes) -> None:  # noqa: N802 - the name Atheris and libFuzzer expect
    if _template is None:
        setup()
    assert _template is not None
    prov = common.Provider(data)
    with common.sandbox() as root:
        run = root / "run"
        shutil.copytree(_template, run, symlinks=True)
        _apply_edits(prov, run)
        tamper_is_checkable = all((run / name).is_file() and (run / name).read_bytes() == _original[name] for name in _KEEP)
        verdict: dict[str, Any] = verify_bundle_hashes(run)
        if tamper_is_checkable and _changed_listed(run) and verdict.get("status") == "verified":
            raise AssertionError("a changed file the manifest lists still verifies")
        _readers(run, full_validation=prov.below(4) == 0)
