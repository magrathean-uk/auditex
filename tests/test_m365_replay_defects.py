"""M365-REPLAY-DEFECTS: three Microsoft 365 defects the SCuBA parity pilot found on unusual input.

1. A list that repeats a row (``acceptedDomains`` with one ``DomainName`` twice) wrote two records with one key and the
   bundle failed ``duplicate_record_key``. Identical repeats collapse; distinct rows sharing a key are kept apart by
   their content, never by their place in the list.
2. Two findings could share one id (the Teams federation finding is named after the policy it reads), failing
   ``duplicate_finding_ids``. Finding ids are unique and do not depend on row order.
3. A malformed remote domain row raised ``ValueError`` at ``remote_domains.detail`` instead of reading not assessed.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from azure_tenant_audit import cli
from azure_tenant_audit.findings import build_findings
from azure_tenant_audit.normalize import build_normalized_snapshot

DOMAIN = {"DomainName": "contoso.example", "Name": "contoso.example"}
FEDERATION = {
    "AllowFederatedUsers": True,
    "AllowPublicUsers": False,
    "AllowTeamsConsumer": False,
    "AllowTeamsConsumerInbound": False,
    "AllowedDomains": {},
    "Identity": "Global",
}


def _run_offline(tmp_path: Path, sample: dict[str, Any]) -> Path:
    sample_path = tmp_path / "sample.json"
    sample_path.write_text(json.dumps(sample), encoding="utf-8")
    assert cli.run_offline(sample_path, tmp_path, "contoso", "replay") == 0
    return tmp_path / "contoso-replay"


def _records(run_dir: Path, section: str) -> list[dict[str, Any]]:
    return json.loads((run_dir / "normalized" / f"{section}.json").read_text(encoding="utf-8"))["records"]


def _accepted(rows: list[dict[str, Any]]) -> dict[str, Any]:
    return {"exchange_policy": {"acceptedDomains": {"value": rows}}}


def _teams(rows: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {"teams_policy": {"tenantFederationConfiguration": {"value": rows}}}


def _snapshot(payloads: dict[str, dict[str, Any]]) -> dict[str, Any]:
    return build_normalized_snapshot(tenant_name="contoso", run_id="replay", collector_payloads=payloads)


# Defect 1: duplicate_record_key


def test_a_repeated_accepted_domain_row_gives_a_valid_bundle_with_one_record(tmp_path: Path) -> None:
    run_dir = _run_offline(tmp_path, _accepted([DOMAIN, dict(DOMAIN)]))
    validation = json.loads((run_dir / "validation.json").read_text(encoding="utf-8"))
    assert validation["valid"] is True, validation["issues"]
    rows = [row for row in _records(run_dir, "exchange_policy_objects") if row.get("source_name") == "acceptedDomains"]
    assert len(rows) == 1


def test_accepted_domain_rows_sharing_a_name_but_differing_are_kept_apart_whatever_the_order() -> None:
    first = {**DOMAIN, "DomainType": "Authoritative"}
    second = {**DOMAIN, "DomainType": "InternalRelay"}

    def keys(rows: list[dict[str, Any]]) -> dict[str, Any]:
        records = _snapshot(_accepted(rows))["exchange_policy_objects"]["records"]
        assert len({record["key"] for record in records}) == len(records) == 2
        return {record["key"]: record for record in records}

    assert keys([first, second]) == keys([second, first])


def test_a_repeat_in_another_section_also_gives_a_valid_bundle(tmp_path: Path) -> None:
    run_dir = _run_offline(tmp_path, {**_teams([FEDERATION, dict(FEDERATION)]), **_accepted([DOMAIN, dict(DOMAIN)])})
    validation = json.loads((run_dir / "validation.json").read_text(encoding="utf-8"))
    assert validation["valid"] is True, validation["issues"]


# Defect 2: duplicate_finding_ids


def _finding_ids(payloads: dict[str, dict[str, Any]]) -> list[str]:
    snapshot = _snapshot(payloads)
    return [finding["id"] for finding in build_findings([], normalized_snapshot=snapshot)]


def test_a_repeated_federation_row_gives_one_finding() -> None:
    ids = _finding_ids(_teams([FEDERATION, dict(FEDERATION)]))
    assert len(ids) == len(set(ids)) == 1


def test_federation_rows_sharing_an_identity_but_differing_give_unique_ids_whatever_the_order() -> None:
    open_consumer = {**FEDERATION, "AllowTeamsConsumer": True}
    forward = _finding_ids(_teams([FEDERATION, open_consumer]))
    backward = _finding_ids(_teams([open_consumer, FEDERATION]))
    assert len(forward) == len(set(forward)) == 2
    assert sorted(forward) == sorted(backward)


def _saved_snapshot(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """A snapshot as an older run wrote it: the federation records still share one key and id."""
    snapshot = _snapshot(_teams([FEDERATION]))
    record = snapshot["teams_policy_objects"]["records"][0]
    snapshot["teams_policy_objects"]["records"] = [{**record, **row} for row in rows]
    return snapshot


def test_findings_over_colliding_saved_records_get_unique_ids_whatever_the_order() -> None:
    rows = [{"allow_teams_consumer": False}, {"allow_teams_consumer": True}]
    forward = [f["id"] for f in build_findings([], normalized_snapshot=_saved_snapshot(rows))]
    backward = [f["id"] for f in build_findings([], normalized_snapshot=_saved_snapshot(rows[::-1]))]
    assert len(forward) == len(set(forward)) == 2
    assert sorted(forward) == sorted(backward)


def test_findings_over_identical_saved_records_are_one_finding() -> None:
    ids = [f["id"] for f in build_findings([], normalized_snapshot=_saved_snapshot([{}, {}]))]
    assert len(ids) == 1
