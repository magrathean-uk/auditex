"""Google Workspace evidence normalisation.

Entry point: `auditex.google_workspace.normalize.build_google_normalized_snapshot`, fed the collector payloads as the
offline replay hands them over, with the domain read from the sample's own directory section (`example.com` if none).

Expected exceptions: none. Normalisation of malformed evidence is meant to degrade, never raise, so any exception, a
non-JSON-serialisable result, a hang, a write or a network attempt is a crash.
"""
from __future__ import annotations

import json
from typing import Any

from fuzz import common

common.bootstrap()

from auditex.google_workspace.normalize import build_google_normalized_snapshot  # noqa: E402
from fuzz import seeds  # noqa: E402

NAME = "google_normalise"
# auditex/__init__ imports the whole M365 engine (azure_tenant_audit.cli and everything under it). Imported plainly before
# instrumentation, so Atheris instruments only the Google code: 36-53 s of start-up per worker otherwise, and on a full
# GH200 node no worker had finished it after 331 s (smokes 9118943 and 9122440).
PRELOAD = ("azure_tenant_audit",)
EXPECTED: tuple[type[BaseException], ...] = ()
_bases: tuple[dict, ...] = ()


def setup() -> None:
    global _bases
    _bases = seeds.gws_documents()


def sample_domain(sample: dict[str, Any]) -> str:
    """The first domain the sample's directory section names, else `example.com`."""
    directory = sample.get("google_directory")
    domains = directory.get("domains") if isinstance(directory, dict) else None
    rows = domains.get("value") if isinstance(domains, dict) else domains
    for row in rows if isinstance(rows, list) else []:
        name = row.get("domainName") if isinstance(row, dict) else None
        if isinstance(name, str) and name:
            return name
    return "example.com"


def TestOneInput(data: bytes) -> None:  # noqa: N802 - the name Atheris and libFuzzer expect
    if not _bases:
        setup()
    sample = common.decode_document(data, _bases)
    if sample is None:
        return
    payloads = common.collector_payloads(sample)
    # A replay names each collector it read. Without the rows no policy read is complete and every date reads as unknown.
    rows = [{"name": name, "status": "ok"} for name in payloads]
    with common.guarded():
        try:
            snapshot = build_google_normalized_snapshot(
                tenant_name="synth", run_id="fuzz", collector_payloads=payloads, domain=sample_domain(sample),
                customer_id="C00000000", result_rows=rows, as_of=common.AS_OF_INSTANT)
            json.dumps(snapshot)
        except EXPECTED:
            return
