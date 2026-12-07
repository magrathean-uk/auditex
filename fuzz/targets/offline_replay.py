"""Offline sample replay: the path behind `auditex run --offline --sample`, run in-process on a temporary directory.

Entry points: `azure_tenant_audit.cli.main(["--offline", "--sample", ...])` for a Microsoft 365 sample and
`auditex.cli.main(["google", "run", "--offline", ...])` for one with `google_*` keys. The sample is written to a private
file inside the sandbox; the run bundle lands in the same sandbox.

Expected outcome: exit code 0 or 1 (a bundle) or 2 (the sample was refused, nothing written). A bundle must carry
`validation.json` with `valid: true` and pass `verify_bundle_hashes`; the one exception is a run that exits 1 with only
`REFUSAL_CODES` issues (a sample mixing two tenants' evidence). Any other exit code, an uncaught exception, a
bundle that fails its own validation or hash check, a hang, a write outside the sandbox or a network attempt is a crash.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
from typing import Any

from fuzz import common

common.bootstrap()

from azure_tenant_audit.bundle_integrity import verify_bundle_hashes  # noqa: E402
from fuzz import seeds  # noqa: E402

NAME = "offline_replay"
EXPECTED: tuple[type[BaseException], ...] = ()
RUN_NAME = "r"
TENANT = "synth"
TIMEOUT = 120
_bases: tuple[dict, ...] = ()


class OracleFailure(AssertionError):
    """The replay finished but broke its own contract; `signature` is what the runner deduplicates on."""

    def __init__(self, message: str, signature: str | None = None) -> None:
        super().__init__(message)
        self.signature = signature


def _pick_bases() -> None:
    global _bases
    m365_docs = seeds.m365_documents()
    _bases = m365_docs[:2] + m365_docs[6:8] + seeds.gws_documents()[:2] + seeds.gws_documents()[-1:]


def setup() -> None:
    """Pick the base documents, then replay one of each provider so lazy imports and rule packs load before timing."""
    _pick_bases()
    for sample in (seeds.m365_documents()[6], seeds.gws_documents()[0]):
        with common.sandbox() as root:
            path = root / "sample.json"
            path.write_text(json.dumps(sample), encoding="utf-8")
            replay(sample, path, root / "runs")


def provider_of(sample: dict[str, Any]) -> str:
    return "gws" if any(str(key).startswith("google_") for key in sample) else "m365"


def google_domain(sample: dict[str, Any]) -> str:
    from fuzz.targets.google_normalise import sample_domain

    return sample_domain(sample)


def replay(sample: dict[str, Any], sample_path: Path, out: Path) -> int:
    """Run one offline replay in-process, with the run's console output discarded; returns the exit code."""
    argv = ["--offline", "--as-of", common.AS_OF, "--sample", str(sample_path), "--tenant-name", TENANT,
            "--run-name", RUN_NAME, "--out", str(out)]
    sink = io.StringIO()
    with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
        try:
            if provider_of(sample) == "gws":
                from auditex import cli as product_cli

                code = product_cli.main(["google", "run", *argv, "--domain", google_domain(sample)])
            else:
                from azure_tenant_audit import cli as engine_cli

                code = engine_cli.main(argv)
        except SystemExit as stop:
            code = stop.code
    return code if isinstance(code, int) else (0 if code is None else 1)


# Validation issues that are the product refusing the sample by design, not a broken bundle: a sample mixing two
# tenants' evidence (a spliced seed) is marked invalid and the run exits 1 (M18-T03c).
REFUSAL_CODES = frozenset({"tenant_identity_conflict"})


def check_bundle(run: Path, exit_code: int = 0) -> None:
    validation = run / "validation.json"
    if not validation.is_file():
        raise OracleFailure("replay exited 0 or 1 without validation.json", "no-validation-json")
    recorded = json.loads(validation.read_text(encoding="utf-8"))
    if recorded.get("valid") is not True:
        issues = recorded.get("issues")
        codes = sorted({str(row.get("code")) for row in issues if isinstance(row, dict)}) if isinstance(issues, list) else []
        if exit_code == 1 and codes and set(codes) <= REFUSAL_CODES:
            return
        raise OracleFailure(f"bundle fails its own validation: {json.dumps(issues)[:600]}",
                            "validation:" + ",".join(codes))
    integrity = verify_bundle_hashes(run)
    if integrity.get("status") != "verified":
        raise OracleFailure(f"bundle fails its own hash check: {integrity.get('status')}",
                            f"hash-check:{integrity.get('status')}")


def TestOneInput(data: bytes) -> None:  # noqa: N802 - the name Atheris and libFuzzer expect
    if not _bases:
        _pick_bases()
    sample = common.decode_document(data, _bases)
    if sample is None:
        return
    try:
        text = json.dumps(sample)
    except (TypeError, ValueError, RecursionError):
        return
    with common.sandbox() as root:
        inbox = root / "in"
        inbox.mkdir(mode=0o700)
        sample_path = inbox / "sample.json"
        descriptor = os.open(sample_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(text)
        out = root / "runs"
        code = replay(sample, sample_path, out)
        run = out / f"{TENANT}-{RUN_NAME}"
        if code in (0, 1):
            check_bundle(run, code)
        elif code != 2:
            raise OracleFailure(f"unexpected exit code {code}", f"exit-code:{code}")
