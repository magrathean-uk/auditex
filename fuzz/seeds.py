#!/usr/bin/env python3
"""Seed corpus builder: synthetic tenants (scripts/synth_tenants) plus the shipped example samples.

Deterministic and offline: the same checkout writes the same bytes. Inputs are synthetic only.

    python3 fuzz/seeds.py --out fuzz/out/corpus [target ...]

Each target gets `<out>/<target>/seed-NNN.json` (a raw sample document, the form byte-level mutation works on) and
`edit-NNN.bin` (a short edit stream: the first bytes pick a base document, the rest drive structure-aware edits).
"""
from __future__ import annotations

import argparse
import json
import random
import sys
from functools import cache
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fuzz import common  # noqa: E402

common.bootstrap()

from synth_tenants import gws, m365  # noqa: E402
from synth_tenants.spec import parse_spec  # noqa: E402

M365_SPEC = {
    "seed": 9101, "provider": "m365", "count": 6, "as_of": common.AS_OF, "users": [8, 9],
    "variants": ["clean", "single:m365.app_credential", "trap:rotation", "single:m365.mail_forwarding_rule",
                 "single:m365.consent_grant", "gap:m365.domain_federation"],
}
GWS_SPEC = {
    "seed": 9102, "provider": "gws", "count": 6, "as_of": common.AS_OF, "users": [8, 9],
    "variants": ["clean", "single:gws.oauth_scope", "single:gws.gmail_forwarding_filter", "trap:internal_forward",
                 "single:gws.super_admin", "gap:gws.dwd_client"],
}
EXAMPLES = common.REPO_ROOT / "examples"
M365_EXAMPLES = ("sample_result.json", "known_bad_result.json", "identity_controls_result.json",
                 "endpoint_posture_result.json", "admin_set_result.json")
EDIT_STREAMS = 8


def _example(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


@cache
def m365_documents() -> tuple[dict[str, Any], ...]:
    """Small synthetic Microsoft 365 samples first, then the shipped example samples."""
    tenants = m365.generate(parse_spec(M365_SPEC, m365.signal_ids(), m365.trap_names()))
    synthetic = [files["sample.json"] for _name, files in tenants]
    shipped = [_example(EXAMPLES / "sample_audit_bundle" / name) for name in M365_EXAMPLES]
    return tuple(synthetic + shipped)


@cache
def gws_documents() -> tuple[dict[str, Any], ...]:
    tenants = gws.generate(parse_spec(GWS_SPEC, gws.signal_ids(), gws.trap_names()))
    synthetic = [files["sample.json"] for _name, files in tenants]
    return tuple(synthetic + [_example(EXAMPLES / "google_workspace_sample.json")])


@cache
def assessment_documents() -> tuple[Any, ...]:
    """Maester, ScubaGear and Monkey365 export shapes (as the importer's own tests build them), then the ScubaGear
    fixtures under tests/fixtures: ScubaResults, provider exports and a test-results list."""
    tenant = "0b8c3f6e-5a4d-4b7e-9d21-6c1f2a3b4c5d"
    stamp = "2026-11-11T09:30:00Z"
    maester = {
        "TenantId": tenant, "CurrentVersion": "2.3.0", "ExecutedAt": stamp,
        "MgContext": {"TenantId": tenant, "Account": "operator@example.com", "AccessToken": "synthetic-not-a-token"},
        "Tests": [{"Id": f"CISA.MS.AAD.3.{n + 1}", "Title": "Require strong authentication", "Result": result,
                   "Severity": "High", "ResultDetail": {"RelatedObjects": [{"Id": "principal-1", "DisplayName": "Example"}]}}
                  for n, result in enumerate(("Passed", "Failed", "Error"))],
    }
    scuba = {
        "MetaData": {"TenantId": tenant, "Tool": "ScubaGear", "ToolVersion": "1.8.0", "TimestampZulu": stamp},
        "Results": {"AAD/identity~checks": [{"GroupName": "Authentication", "Controls": [
            {"Control ID": f"MS.AAD.3.{n + 1}v1", "Requirement": "Require MFA.<div>badge text</div>", "Result": result,
             "Criticality": "Shall", "Details": "synthetic detail"}
            for n, result in enumerate(("Pass", "Fail", "N/A", "Warning"))]}]},
        "Raw": {"note": "synthetic"},
    }
    monkey = {
        "metadata": {"product": {"name": "Monkey365", "version": "1.0.0"}, "version": "1.1.0"},
        "findingInfo": {"id": "Monkey365-synthetic-check-1", "title": "Review privileged access"},
        "cloud": {"provider": "Microsoft365", "organization": {"id": tenant, "name": "Customer"},
                  "account": {"id": tenant, "name": "Customer"}},
        "time": stamp, "statusCode": "pass", "status": "New", "severity": "High",
        "resources": {"id": "principal-1", "data": {"note": "synthetic"}},
    }
    fixtures = common.REPO_ROOT / "tests" / "fixtures"
    names = ("scubagear-export/mocktenant-scubaresults.json", "scubagear-export/mocktenant-provider-export.json",
             "scubagear-export/mocktenant-testresults.json", "scuba-parity/scubagear-results.json")
    return (maester, scuba, monkey, [monkey, {**monkey, "statusCode": "fail"}]) + tuple(
        json.loads((fixtures / name).read_text(encoding="utf-8")) for name in names)


def all_documents() -> tuple[dict[str, Any], ...]:
    return m365_documents() + gws_documents()


def _dump(document: Any) -> bytes:
    return json.dumps(document, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _edit_streams(label: str) -> list[bytes]:
    rng = random.Random(f"auditex-fuzz-{label}")
    return [rng.randbytes(8 + 6 * number) for number in range(EDIT_STREAMS)]


def seeds_for(target: str) -> list[tuple[str, bytes]]:
    """The (file name, bytes) pairs for one target."""
    documents: tuple[dict[str, Any], ...]
    if target == "graph_normalise":
        documents = m365_documents()
    elif target == "google_normalise":
        documents = gws_documents()
    elif target == "offline_replay":
        documents = m365_documents()[:2] + m365_documents()[6:8] + gws_documents()[:2] + gws_documents()[-1:]
    elif target == "bundle_verify":
        documents = ()
    elif target == "assessment_import":
        documents = assessment_documents()
    elif target in ("report_render", "mcp_inputs", "cli_redaction"):
        documents = ()
    else:
        raise SystemExit(f"unknown target: {target}")
    rows = [(f"seed-{number:03d}.json", _dump(document)) for number, document in enumerate(documents)]
    rows.extend((f"edit-{number:03d}.bin", data) for number, data in enumerate(_edit_streams(target)))
    return rows


def write_seeds(out: Path, targets: list[str]) -> dict[str, int]:
    written: dict[str, int] = {}
    for target in targets:
        directory = out / target
        directory.mkdir(parents=True, exist_ok=True)
        rows = seeds_for(target)
        for name, data in rows:
            (directory / name).write_bytes(data)
        written[target] = len(rows)
    return written


def main(argv: list[str] | None = None) -> int:
    from fuzz.targets import TARGETS

    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--out", type=Path, required=True, help="Corpus root; one sub-directory per target.")
    parser.add_argument("targets", nargs="*", help=f"Targets (default: all of {', '.join(TARGETS)}).")
    args = parser.parse_args(argv)
    unknown = sorted(set(args.targets) - set(TARGETS))
    if unknown:
        parser.error(f"unknown target(s): {', '.join(unknown)}")
    counts = write_seeds(args.out, list(args.targets) or list(TARGETS))
    for target, count in counts.items():
        print(f"{target}: {count} seeds")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
