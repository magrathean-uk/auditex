"""Microsoft 365 Graph evidence normalisation.

Entry points: `azure_tenant_audit.normalize.build_normalized_snapshot` then `build_normalization_diagnostics`, fed the
collector payloads exactly as the offline replay hands them over (every object-valued key of the sample).

Expected exceptions: `EndpointEvidenceError` only. Normalisation of malformed evidence is meant to degrade (gaps,
diagnostics), never raise, so any other exception, a non-JSON-serialisable result, a hang, a write or a network
attempt is a crash.
"""
from __future__ import annotations

import json
from datetime import UTC, datetime

from fuzz import common

common.bootstrap()

from azure_tenant_audit.chunk_reader import EndpointEvidenceError  # noqa: E402
from azure_tenant_audit.normalize import (  # noqa: E402
    build_normalization_diagnostics,
    build_normalized_snapshot,
)
from fuzz import seeds  # noqa: E402

NAME = "graph_normalise"
EXPECTED: tuple[type[BaseException], ...] = (EndpointEvidenceError,)
_AS_OF = datetime.fromisoformat(common.AS_OF).replace(tzinfo=UTC)
_bases: tuple[dict, ...] = ()


def setup() -> None:
    global _bases
    _bases = seeds.m365_documents()


def TestOneInput(data: bytes) -> None:  # noqa: N802 - the name Atheris and libFuzzer expect
    if not _bases:
        setup()
    sample = common.decode_document(data, _bases)
    if sample is None:
        return
    payloads = common.collector_payloads(sample)
    with common.guarded():
        try:
            snapshot = build_normalized_snapshot(tenant_name="synth", run_id="fuzz", collector_payloads=payloads,
                                                 as_of=_AS_OF)
            build_normalization_diagnostics(snapshot)
            json.dumps(snapshot)
        except EXPECTED:
            return
