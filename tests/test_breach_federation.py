"""Breach sweep W2-4: the Golden SAML pattern on a federated domain's federationConfiguration (domains_hybrid)."""
from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from graph_fakes import FakeGraph, load, run_collectors
from requests.exceptions import Timeout

from azure_tenant_audit import breach
from azure_tenant_audit.api_inventory import build_api_call_inventory
from azure_tenant_audit.breach import federation
from azure_tenant_audit.collectors.domains_hybrid import (
    DomainsHybridCollector,
    read_federation_configurations,
)
from azure_tenant_audit.federation_evidence import certificate_summary
from azure_tenant_audit.graph import GraphError
from azure_tenant_audit.normalize import build_normalized_snapshot

RULE = "breach.federation_config_suspicious"
NOW = datetime(2026, 12, 5, tzinfo=UTC)
EARLY = datetime(2026, 6, 1, tzinfo=UTC)
# Two self-signed test certificates (EC P-256, subject CN=ADFS Signing - sts.contoso.example): the current one valid
# 1 Jan 2026 to 1 Jan 2027, the next one 1 Dec 2026 to 1 Dec 2027. Public test data, no private key kept.
CERT_A = (
    "MIIBjzCCATSgAwIBAgIUNxcv0qA2J2Jv+JJRLjQCP8PAVXAwCgYIKoZIzj0EAwIwLTErMCkGA1UEAwwiQURGUyBTaWduaW5nIC0gc3RzLmNvbnRvc28u"
    "ZXhhbXBsZTAeFw0yNjAxMDEwMDAwMDBaFw0yNzAxMDEwMDAwMDBaMC0xKzApBgNVBAMMIkFERlMgU2lnbmluZyAtIHN0cy5jb250b3NvLmV4YW1wbGUw"
    "WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATHX7vQWkpukgFt7h+YthreOTBGaonwHgSrHwlem/7VNs2hVG/cauEyldCgLYrUcYNHCy1geO3mN73Hu4cJ"
    "PWcgozIwMDAdBgNVHQ4EFgQUctTbS8OYKt5REwo2hClD1PZeN+wwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNJADBGAiEAkP2eajMRPL0ef5ld"
    "WvOBpKq0TXV1NvCU99BfMMWT8iMCIQClvJeAK3L9k6icYu/1V9zUF9F2hkOROHY+EvCYB2L7pQ=="
)
CERT_B = (
    "MIIBjzCCATSgAwIBAgIUcHB4E2gwWB3QHuK+Hjo0GnYKkPEwCgYIKoZIzj0EAwIwLTErMCkGA1UEAwwiQURGUyBTaWduaW5nIC0gc3RzLmNvbnRvc28u"
    "ZXhhbXBsZTAeFw0yNjEyMDEwMDAwMDBaFw0yNzEyMDEwMDAwMDBaMC0xKzApBgNVBAMMIkFERlMgU2lnbmluZyAtIHN0cy5jb250b3NvLmV4YW1wbGUw"
    "WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARLNd8QqQ5k3I1nkPgwT4022TjWDJ6qcigl03ej/fPXg5/mS4Hna9IuGbmJPm4Uaa5HVEpscBxn+nSroWZW"
    "M0/AozIwMDAdBgNVHQ4EFgQU3KYa9COuE/1jkBLl+LEIbVWxvrMwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNJADBGAiEAkV0Yr6JhrDl5B5y2"
    "V/zDiY88PgrYduqRGHK32mxIYMkCIQDGrAiz6aaAZjEaHG++7tk0vcU6Am55DZocdpx1tK2B7Q=="
)
THUMB_A = "5D95D9CFC82099237040197ECA51E2E8193B87BC"
THUMB_B = "79F1A800219EFBC2A4E358851F385C30E974021B"
SUBJECT = "77f419aa6a5a5ccf"
ADFS = {
    "issuerUri": "http://sts.contoso.example/adfs/services/trust",
    "passiveSignInUri": "https://sts.contoso.example/adfs/ls/",
    "activeSignInUri": "https://sts.contoso.example/adfs/services/trust/2005/usernamemixed",
    "federatedIdpMfaBehavior": "acceptIfMfaDoneByFederatedIdp",
    "isSignedAuthenticationRequestRequired": False,
    "signingCertificate": CERT_A,
}


def _summary(thumb: str, start: str, end: str, subject: str = SUBJECT) -> dict:
    return {"thumbprint": thumb, "not_before": start, "not_after": end, "subject_hash": subject}


A = _summary(THUMB_A, "2026-01-01T00:00:00Z", "2027-01-01T00:00:00Z")
B = _summary(THUMB_B, "2026-12-01T00:00:00Z", "2027-12-01T00:00:00Z")


class Client:
    """Answers GET /domains/{id}/federationConfiguration from a dict; a value that is an exception is raised."""

    def __init__(self, answers: dict) -> None:
        self.answers, self.calls = answers, []

    def get_json(self, path: str, params=None, full_url: bool = False) -> dict:
        self.calls.append(path)
        answer = self.answers[path.split("/")[2]]
        if isinstance(answer, Exception):
            raise answer
        return answer


def _domains(*names: str, managed: tuple[str, ...] = ()) -> list[dict]:
    return [{"id": n, "authenticationType": "Federated"} for n in names] + [{"id": n, "authenticationType": "Managed"} for n in managed]


def _config(**changes) -> dict:
    return {"value": [{**ADFS, **changes}]}


def _snapshot(section) -> dict:
    return build_normalized_snapshot(tenant_name="t", run_id="r", collector_payloads={"domains_hybrid": {"federationConfigurations": section}})


def _raw_section(*rows: dict, count: int | None = None, **extra) -> dict:
    return {"value": list(rows), "state": "read", "fanout_limit": 50,
            "federated_domain_count": len(rows) if count is None else count, **extra}


def _ok(domain: str, **config) -> dict:
    base = {"issuerUri": ADFS["issuerUri"], "passiveSignInUri": ADFS["passiveSignInUri"], "signingCertificate": A}
    return {"domain": domain, "status": "ok", "configuration": {**base, **config}}


def _found(snapshot: dict, now: datetime = NOW) -> dict[str, dict]:
    return {f["id"]: f for f in breach.run_rules(snapshot, now=now) if f["rule_id"] == RULE}


# ------------------------------------------------------------------------------------------------------------ collector


def test_certificate_summary_keeps_thumbprint_dates_and_subject_hash_only() -> None:
    assert certificate_summary(CERT_A) == {
        "thumbprint": THUMB_A, "not_before": "2026-01-01T00:00:00Z", "not_after": "2027-01-01T00:00:00Z", "subject_hash": SUBJECT,
    }
    for bad in (None, "", "   ", 7, "not base64!", "QUJD", CERT_A[:-20]):
        assert certificate_summary(bad) is None


def test_only_federated_domains_are_read_and_whole_certificates_are_never_kept() -> None:
    client = Client({"contoso.example": _config(nextSigningCertificate=CERT_B)})
    section = read_federation_configurations(client, _domains("contoso.example", managed=("cloud.example",)), True)
    assert client.calls == ["/domains/contoso.example/federationConfiguration"]
    assert section["state"] == "read" and section["federated_domain_count"] == 1
    [row] = section["value"]
    assert row == {"domain": "contoso.example", "status": "ok", "configuration": {
        "issuerUri": "http://sts.contoso.example/adfs/services/trust",
        "passiveSignInUri": "https://sts.contoso.example/adfs/ls/",
        "activeSignInUri": "https://sts.contoso.example/adfs/services/trust/2005/usernamemixed",
        "federatedIdpMfaBehavior": "acceptIfMfaDoneByFederatedIdp",
        "isSignedAuthenticationRequestRequired": False,
        "signingCertificate": A, "nextSigningCertificate": B,
    }}
    text = json.dumps(section)
    assert CERT_A[:40] not in text and CERT_B[:40] not in text


def test_managed_only_tenant_reads_nothing_and_is_read() -> None:
    client = Client({})
    section = read_federation_configurations(client, _domains(managed=("cloud.example",)), True)
    assert client.calls == [] and section == {"value": [], "state": "read", "fanout_limit": 50, "federated_domain_count": 0}


def test_refused_read_stops_the_fanout_and_reads_scope_not_granted() -> None:
    events: list = []
    client = Client({"a.example": GraphError("Forbidden", status=403), "b.example": _config()})
    section = read_federation_configurations(client, _domains("a.example", "b.example"), True, lambda *e: events.append(e))
    assert client.calls == ["/domains/a.example/federationConfiguration"]
    assert section["state"] == "not_assessed" and section["not_assessed_reason"] == "scope_not_granted"
    assert section["refusal_class"] == "insufficient_permissions" and section["value"] == [] and "error_class" not in section
    assert events == [("collector.optional_scope.refused", "Optional federation read refused", {"scope": "Domain-InternalFederation.Read.All"})]


def test_failed_and_malformed_answers_mark_that_domain_only() -> None:
    client = Client({
        "a.example": GraphError("boom", status=500),
        "b.example": {"value": [ADFS, ADFS]},
        "c.example": _config(signingCertificate="garbage"),
        "d.example": _config(issuerUri=None),
        "e.example": _config(isSignedAuthenticationRequestRequired="yes"),
        "f.example": {"value": "x"},
        "g.example": _config(nextSigningCertificate="garbage"),
        "h.example": _config(),
    })
    names = ("a.example", "b.example", "c.example", "d.example", "e.example", "f.example", "g.example", "h.example")
    section = read_federation_configurations(client, _domains(*names), True)
    assert [(r["domain"], r["status"]) for r in section["value"]] == [
        ("a.example", "failed"), ("b.example", "malformed"), ("c.example", "malformed"), ("d.example", "malformed"),
        ("e.example", "malformed"), ("f.example", "malformed"), ("g.example", "malformed"), ("h.example", "ok"),
    ]
    assert section["state"] == "read"


def test_fanout_is_bounded_and_marked_truncated() -> None:
    names = [f"d{n:02d}.example" for n in range(51)]
    client = Client({name: _config() for name in names})
    section = read_federation_configurations(client, _domains(*names), True)
    assert len(client.calls) == 50 and section["collection_truncated"] is True and section["truncation_reason"] == "fanout_limit"
    assert section["federated_domain_count"] == 51
    assert section["omitted_domain_count"] == 1
    assert federation.coverage(_snapshot(section), now=NOW) == ({}, {RULE: "fanout_truncated:1"})


def test_unread_domain_list_is_not_assessed_without_any_call() -> None:
    client = Client({})
    section = read_federation_configurations(client, _domains("a.example"), False)
    assert client.calls == [] and section["state"] == "not_assessed" and section["not_assessed_reason"] == "domains_unread"


def test_optional_scope_is_declared_and_never_required() -> None:
    hints = json.loads(Path("configs/collector-permissions.json").read_text(encoding="utf-8"))["collector_permissions"]["domains_hybrid"]
    assert hints["optional_graph_scopes"] == DomainsHybridCollector.optional_permissions == ["Domain-InternalFederation.Read.All"]
    assert hints["graph_scopes"] == DomainsHybridCollector.required_permissions == ["Directory.Read.All"]
    assert "Blast radius" in hints["optional_graph_scope_notes"]["Domain-InternalFederation.Read.All"]
    text = json.dumps(hints)
    assert "Domain.ReadWrite.All" not in text and "Domain-InternalFederation.ReadWrite.All" not in text


def test_live_run_reads_federation_with_a_get_only_and_the_bundle_keeps_no_certificate(monkeypatch, tmp_path) -> None:
    fake = FakeGraph(
        lists={"/domains": _domains("contoso.example", managed=("cloud.example",)), "/users": []},
        objects={"/organization": {"value": [{"id": "t-1", "displayName": "Acme"}]},
                 "/domains/contoso.example/federationConfiguration": _config(nextSigningCertificate=CERT_B)},
    )
    rc, run_dir = run_collectors(monkeypatch, tmp_path, fake, "domains_hybrid")
    assert rc in (0, 1)
    assert "json /domains/contoso.example/federationConfiguration" in fake.calls
    assert not [c for c in fake.calls if "federationConfiguration" in c and not c.startswith("json ")]
    for path in run_dir.rglob("*"):
        if path.is_file():
            text = path.read_text(encoding="utf-8", errors="replace")
            assert CERT_A[:40] not in text and CERT_B[:40] not in text, path
    normalized = json.loads((run_dir / "normalized" / "domain_federation_configs.json").read_text(encoding="utf-8"))
    kinds = sorted(r["kind"] for r in normalized["records"])
    assert kinds == ["domain_federation_configuration", "domain_federation_read"]


def test_live_run_with_the_scope_refused_reads_not_assessed(monkeypatch, tmp_path) -> None:
    fake = FakeGraph(
        lists={"/domains": _domains("contoso.example"), "/users": []},
        objects={"/organization": {"value": [{"id": "t-1", "displayName": "Acme"}]}},
        errors={"/domains/contoso.example/federationConfiguration": (403, "Insufficient privileges")},
    )
    rc, run_dir = run_collectors(monkeypatch, tmp_path, fake, "domains_hybrid")
    assert rc in (0, 1)
    normalized = json.loads((run_dir / "normalized" / "domain_federation_configs.json").read_text(encoding="utf-8"))
    [read] = normalized["records"]
    assert read["state"] == "not_assessed" and read["reason"] == "scope_not_granted"
    assert read["error_class"] == "insufficient_permissions"


def _ledger_status(run_dir: Path, collector: str) -> set[str]:
    ledger = json.loads((run_dir / "normalized" / "coverage_ledger.json").read_text(encoding="utf-8"))
    rows = ledger.get("records") if isinstance(ledger, dict) else ledger
    return {row.get("coverage_status") for row in rows if row.get("collector") == collector}


def test_offline_replay_of_a_refused_federation_read_keeps_the_collector_ok(tmp_path) -> None:
    """The refusal of the optional read is the section's state, never the collector's: a replay must not read blocked."""
    from azure_tenant_audit import cli as engine_cli

    sample = tmp_path / "sample.json"
    sample.write_text(json.dumps({"domains_hybrid": {
        "organization": {"value": [{"id": "t-1", "displayName": "Acme"}]},
        "domains": {"value": _domains("contoso.example")},
        "syncSampleUsers": {"value": []},
        "federationConfigurations": {"value": [], "state": "not_assessed", "not_assessed_reason": "scope_not_granted",
                                     "refusal_class": "insufficient_permissions", "fanout_limit": 50, "federated_domain_count": 1},
    }}), encoding="utf-8")
    assert engine_cli.main(["--offline", "--sample", str(sample), "--tenant-name", "t", "--run-name", "f", "--out", str(tmp_path),
                            "--as-of", "2026-12-05"]) == 0
    assert _ledger_status(tmp_path / "t-f", "domains_hybrid") == {"complete_offline_sample"}


# ----------------------------------------------------------------------------------------------------------------- rule


def test_rogue_second_certificate_fires_high() -> None:
    rogue = _summary(THUMB_B, "2026-05-20T00:00:00Z", "2028-05-20T00:00:00Z", subject="0123456789abcdef")
    found = _found(_snapshot(_raw_section(_ok("contoso.example", nextSigningCertificate=rogue))))
    [f] = found.values()
    assert f["id"] == "breach:federation:contoso.example" and f["severity"] == "high"
    assert f["affected_objects"] == ["contoso.example"] and f["returned_value"] == ["second_signing_certificate"]
    assert f["category"] == "persistence"


def test_issuer_on_another_host_fires() -> None:
    found = _found(_snapshot(_raw_section(_ok("contoso.example", issuerUri="http://sts.evil-sso.example/adfs/services/trust"))))
    assert found["breach:federation:contoso.example"]["returned_value"] == ["issuer_host_mismatch"]


def test_same_subject_next_certificate_far_from_expiry_fires_and_near_expiry_is_a_rollover() -> None:
    snapshot = _snapshot(_raw_section(_ok("contoso.example", nextSigningCertificate=B)))
    assert _found(snapshot, NOW) == {}
    assert _found(snapshot, EARLY)["breach:federation:contoso.example"]["returned_value"] == ["second_signing_certificate"]


@pytest.mark.parametrize("nxt", [
    _summary(THUMB_B, "2026-12-01T00:00:00Z", "2027-12-01T00:00:00Z", subject="0123456789abcdef"),  # another subject
    _summary(THUMB_B, "2025-12-01T00:00:00Z", "2027-12-01T00:00:00Z"),  # starts before the current one
    _summary(THUMB_B, "2026-12-01T00:00:00Z", "2026-12-20T00:00:00Z"),  # ends before the current one
])
def test_next_certificate_that_is_not_a_rollover_fires(nxt: dict) -> None:
    assert list(_found(_snapshot(_raw_section(_ok("contoso.example", nextSigningCertificate=nxt))))) == ["breach:federation:contoso.example"]


@pytest.mark.parametrize("config", [
    {},  # one certificate, issuer on the sign-in host
    {"issuerUri": "http://www.okta.com/exk1abc", "passiveSignInUri": "https://acme.okta.com/app/office365/exk1abc/sso/wsfed/passive"},
    {"issuerUri": "http://idp.contoso.co.uk/adfs/services/trust", "passiveSignInUri": "https://sts.contoso.co.uk/adfs/ls/"},
])
def test_normal_configurations_raise_nothing(config: dict) -> None:
    snapshot = _snapshot(_raw_section(_ok("contoso.example", **config)))
    assert _found(snapshot) == {} and federation.coverage(snapshot, now=NOW) == ({}, {})


def test_co_uk_registrable_domains_are_compared_one_label_deeper() -> None:
    config = {"issuerUri": "http://sts.evil.co.uk/adfs/services/trust", "passiveSignInUri": "https://sts.contoso.co.uk/adfs/ls/"}
    assert list(_found(_snapshot(_raw_section(_ok("contoso.example", **config))))) == ["breach:federation:contoso.example"]


# ------------------------------------------------------------------------------------------------------- not assessed


def test_absent_refused_or_unread_sections_are_gaps_never_clear() -> None:
    assert federation.coverage({}, now=NOW) == ({RULE: "section_absent"}, {})
    assert federation.coverage(_snapshot({"value": [], "state": "not_assessed", "not_assessed_reason": "scope_not_granted"}), now=NOW) == (
        {RULE: "scope_not_granted"}, {})
    assert federation.coverage(_snapshot({"value": [], "state": "not_assessed", "not_assessed_reason": "domains_unread"}), now=NOW) == (
        {RULE: "domains_unread"}, {})


@pytest.mark.parametrize("section", [
    "x", [], {"value": "x", "state": "read"}, {"value": [], "state": "maybe"},
    {"value": [], "state": "read"},  # no federated_domain_count
    {"value": [], "state": "read", "federated_domain_count": True},
    {"value": [], "state": "read", "federated_domain_count": -1},
    {"value": [], "state": "read", "federated_domain_count": 1},  # a counted domain with no row
    {"value": ["x"], "state": "read", "federated_domain_count": 1},  # a row that is not an object
])
def test_malformed_sections_are_not_assessed(section) -> None:
    snapshot = _snapshot(section)
    assert federation.coverage(snapshot, now=NOW) == ({RULE: "malformed_section"}, {}) and _found(snapshot) == {}


@pytest.mark.parametrize("change", [
    {"signingCertificate": None}, {"signingCertificate": {"thumbprint": THUMB_A}}, {"issuerUri": 7}, {"issuerUri": None},
    {"passiveSignInUri": ""}, {"passiveSignInUri": "not a url"}, {"isSignedAuthenticationRequestRequired": "no"},
    {"nextSigningCertificate": {**B, "not_after": "garbage"}}, {"nextSigningCertificate": {**B, "not_after": "2025-01-01T00:00:00Z"}},
    {"nextSigningCertificate": "x"}, {"signingCertificate": {**A, "subject_hash": ""}},
])
def test_malformed_configuration_is_never_judged(change: dict) -> None:
    # The malformed next certificate also comes with an issuer mismatch: unreadable data never confirms a finding.
    row = _ok("contoso.example", **{"issuerUri": "http://sts.evil-sso.example/x", **change})
    snapshot = _snapshot(_raw_section(row))
    assert _found(snapshot) == {}
    assert federation.coverage(snapshot, now=NOW) == ({RULE: "malformed_config"}, {})


def test_some_domains_unread_or_malformed_is_partial_and_the_rest_still_judged() -> None:
    bad = _ok("bad.example", issuerUri="http://sts.evil-sso.example/x")
    failed = {"domain": "a.example", "status": "failed", "error_class": "read_failed"}
    snapshot = _snapshot(_raw_section(failed, bad))
    assert federation.coverage(snapshot, now=NOW) == ({}, {RULE: "federation_config_unread:1"})
    assert list(_found(snapshot)) == ["breach:federation:bad.example"]
    malformed = {"domain": "m.example", "status": "malformed"}
    assert federation.coverage(_snapshot(_raw_section(malformed, _ok("ok.example"))), now=NOW) == ({}, {RULE: "malformed_config:1"})
    assert federation.coverage(_snapshot(_raw_section(failed)), now=NOW) == ({RULE: "federation_config_unread"}, {})


def test_no_federated_domain_with_a_read_section_is_clear() -> None:
    assert federation.coverage(_snapshot(_raw_section()), now=NOW) == ({}, {})


def test_catalogue_registers_the_signal_and_the_rule() -> None:
    [signal] = [s for s in breach.catalogue("m365") if s["id"] == "m365.federation_configuration"]
    assert signal["rule_ids"] == [RULE] and signal["wave"] == 2 and signal["required_sections"] == ["domain_federation_configs"]
    assert signal["parameters"]["section_collectors"] == {"domain_federation_configs": ["domains_hybrid"]}


@pytest.mark.parametrize("claims", [{"app_roles": ["Directory.Read.All"]}, {"delegated_scopes": ["Directory.Read.All"]}, {"app_roles": []}])
@pytest.mark.parametrize("federated", [True, False])
def test_known_missing_grant_skips_federation_even_with_no_federated_domains(claims, federated) -> None:
    domains = _domains("contoso.example") if federated else _domains(managed=("contoso.example",))
    client = FakeGraph(lists={"/domains": domains}, objects={"/domains/contoso.example/federationConfiguration": _config()})
    client.token_claims = lambda: claims
    result = DomainsHybridCollector().run({"client": client})
    assert "json /domains/contoso.example/federationConfiguration" not in client.calls
    assert federation.coverage(_snapshot(result.payload["federationConfigurations"]), now=NOW) == (
        {"breach.federation_config_suspicious": "scope_not_granted"}, {},
    )
    assert result.status == "ok"


@pytest.mark.parametrize("claims", [
    {"app_roles": ["Domain-InternalFederation.Read.All"]},
    {"delegated_scopes": ["Domain-InternalFederation.Read.All"]},
])
def test_granted_managed_only_inventory_is_clear(claims) -> None:
    client = FakeGraph(lists={"/domains": _domains(managed=("contoso.example",))})
    client.token_claims = lambda: claims
    result = DomainsHybridCollector().run({"client": client})
    assert federation.coverage(_snapshot(result.payload["federationConfigurations"]), now=NOW) == ({}, {})


@pytest.mark.parametrize(("failure", "error_class"), [
    (GraphError("Forbidden", status=403), "insufficient_permissions"),
    (Timeout("read timed out"), "transport_error"),
    (ValueError("expected JSON"), "malformed_response"),
])
def test_federation_failure_after_success_preserves_the_collector_and_each_domain(failure, error_class) -> None:
    class MixedGraph(FakeGraph):
        def get_json(self, path, params=None, full_url=False):
            if path == "/domains/b.example/federationConfiguration":
                self.calls.append("json " + path)
                raise failure
            return super().get_json(path, params=params, full_url=full_url)

    client = MixedGraph(
        lists={"/domains": _domains("a.example", "b.example", "c.example"), "/users": [{"id": "sample-user"}]},
        objects={
            "/organization": {"value": [{"id": "sample-org"}]},
            "/domains/a.example/federationConfiguration": _config(issuerUri="https://elsewhere.example/sso"),
            "/domains/c.example/federationConfiguration": _config(),
        },
    )
    result = DomainsHybridCollector().run({"client": client})
    assert result.status == "ok"
    assert result.payload["domains"]["value"] == [
        {"id": "a.example", "authenticationType": "Federated"},
        {"id": "b.example", "authenticationType": "Federated"},
        {"id": "c.example", "authenticationType": "Federated"},
    ]
    assert result.payload["organization"]["value"] == [{"id": "sample-org"}]
    assert result.payload["syncSampleUsers"]["value"] == [{"id": "sample-user"}]
    section = result.payload["federationConfigurations"]
    assert [(row["domain"], row["status"]) for row in section["value"]] == [
        ("a.example", "ok"), ("b.example", "failed"), ("c.example", "ok"),
    ]
    assert section["value"][1]["error_class"] == error_class
    snapshot = _snapshot(section)
    assert list(_found(snapshot)) == ["breach:federation:a.example"]
    assert federation.coverage(snapshot, now=NOW) == ({}, {"breach.federation_config_suspicious": "federation_config_unread:1"})


@pytest.mark.parametrize("page", [
    {"value": [{"id": "a.example", "authenticationType": None}]},
    {"value": [{"id": None, "authenticationType": "Managed"}]},
    {"value": [{"id": "bad/host", "authenticationType": "Managed"}]},
    {"value": ["unknown-domain-row"]},
    {},
])
def test_malformed_domain_inventory_cannot_clear_federation(page) -> None:
    class BadInventoryGraph(FakeGraph):
        def iter_pages(self, path, params=None):
            if path == "/domains":
                yield page
            else:
                yield from super().iter_pages(path, params=params)

        def iter_items(self, path, params=None, result_limit=None):
            if path == "/domains":
                return iter(page.get("value", []))
            return super().iter_items(path, params=params, result_limit=result_limit)

    result = DomainsHybridCollector().run({"client": BadInventoryGraph(), "chunk_writer": lambda *_: "chunk.json"})
    assert federation.coverage(_snapshot(result.payload["federationConfigurations"]), now=NOW) == (
        {"breach.federation_config_suspicious": "domains_unread"}, {},
    )


@pytest.mark.parametrize("answer", [
    {"value": [ADFS], "@odata.nextLink": "https://graph.microsoft.com/v1.0/domains?skip=1"},
    _config(passiveSignInUri="https://sts.contoso.example:bad/adfs/ls/"),
    _config(issuerUri="https://[not-a-host]/id"),
    _config(activeSignInUri="https://sts.contoso.example:99999/trust"),
    _config(passiveSignInUri="https://sts.contoso.example:/adfs/ls/"),
])
def test_malformed_federation_response_never_marks_a_domain_ok(answer) -> None:
    section = read_federation_configurations(Client({"a.example": answer}), _domains("a.example"), True)
    assert section["value"] == [{"domain": "a.example", "status": "malformed", "error_class": "malformed_response"}]
    assert federation.coverage(_snapshot(section), now=NOW) == ({"breach.federation_config_suspicious": "malformed_config"}, {})


def _replay_federation(tmp_path, section) -> Path:
    from azure_tenant_audit import cli as engine_cli

    sample = tmp_path / "sample.json"
    sample.write_text(json.dumps({"domains_hybrid": {
        "organization": {"value": [{"id": "t-1", "displayName": "Acme"}]},
        "domains": {"value": _domains("contoso.example")},
        "syncSampleUsers": {"value": []},
        "federationConfigurations": section,
    }}), encoding="utf-8")
    assert engine_cli.main(["--offline", "--sample", str(sample), "--tenant-name", "t", "--run-name", "f",
                            "--out", str(tmp_path), "--as-of", "2026-12-05"]) == 0
    return tmp_path / "t-f"


@pytest.mark.parametrize("status", [[], {"value": "ok"}])
def test_replay_of_wrong_typed_status_keeps_an_unread_row(tmp_path, status) -> None:
    run_dir = _replay_federation(tmp_path, _raw_section({"domain": "contoso.example", "status": status}))
    normalized = load(run_dir, "normalized/domain_federation_configs.json")
    [row] = [row for row in normalized["records"] if row["kind"] == "domain_federation_configuration"]
    assert row["domain"] == "contoso.example" and row["status"] == "malformed"
    assert federation.coverage({"domain_federation_configs": normalized}, now=NOW) == (
        {"breach.federation_config_suspicious": "malformed_config"}, {},
    )


@pytest.mark.parametrize(("issuer", "passive"), [
    ("https://one.github.io/issuer", "https://two.github.io/sso"),
    ("https://one.azurewebsites.net/issuer", "https://two.azurewebsites.net/sso"),
    ("https://one.okta.com/issuer", "https://two.okta.com/sso"),
    ("https://one.foo.kawasaki.jp/issuer", "https://two.foo.kawasaki.jp/sso"),
])
def test_shared_provider_suffix_alone_does_not_clear_issuer(issuer, passive) -> None:
    snapshot = _snapshot(_raw_section(_ok("contoso.example", issuerUri=issuer, passiveSignInUri=passive)))
    assert _found(snapshot) == {}
    assert federation.coverage(snapshot, now=NOW) == ({"breach.federation_config_suspicious": "issuer_not_judged"}, {})


def test_same_tenant_under_shared_provider_suffix_is_consistent() -> None:
    snapshot = _snapshot(_raw_section(_ok("contoso.example", issuerUri="https://login.one.github.io/issuer",
                                         passiveSignInUri="https://one.github.io/sso")))
    assert _found(snapshot) == {} and federation.coverage(snapshot, now=NOW) == ({}, {})


@pytest.mark.parametrize("issuer", ["https://fabrikam.example/adfs/services/trust", "https://iss.fabrikam.example/adfs/trust"])
def test_adfs_per_domain_issuer_can_use_another_brands_service(issuer) -> None:
    snapshot = _snapshot(_raw_section(_ok("fabrikam.example", issuerUri=issuer)))
    assert _found(snapshot) == {} and federation.coverage(snapshot, now=NOW) == ({}, {})


@pytest.mark.parametrize("issuer", ["exk1abc00234567890xyz", "https://exk1abc00234567890xyz", "urn:example:acme/issuer"])
def test_opaque_issuer_does_not_suppress_independent_certificate_check(issuer) -> None:
    rogue = {**B, "subject_hash": "0123456789abcdef"}
    snapshot = _snapshot(_raw_section(_ok("contoso.example", issuerUri=issuer,
                                        passiveSignInUri="https://acme.okta.com/sso", nextSigningCertificate=rogue)))
    assert _found(snapshot)["breach:federation:contoso.example"]["returned_value"] == ["second_signing_certificate"]
    assert federation.coverage(snapshot, now=NOW) == ({"breach.federation_config_suspicious": "issuer_not_judged"}, {})


@pytest.mark.parametrize(("now", "next_certificate"), [
    (datetime(2027, 4, 1, tzinfo=UTC), B),
    (NOW, {**B, "not_before": "2027-03-01T00:00:00Z"}),
])
def test_expired_or_nonoverlapping_signing_pair_is_suspicious(now, next_certificate) -> None:
    snapshot = _snapshot(_raw_section(_ok("contoso.example", nextSigningCertificate=next_certificate)))
    assert _found(snapshot, now)["breach:federation:contoso.example"]["returned_value"] == ["second_signing_certificate"]


@pytest.mark.parametrize("now", [NOW, datetime(2026, 6, 1, tzinfo=UTC)])
def test_next_certificate_equal_to_current_is_one_certificate(now) -> None:
    snapshot = _snapshot(_raw_section(_ok("contoso.example", nextSigningCertificate=A)))
    assert _found(snapshot, now) == {}
    assert federation.coverage(snapshot, now=now) == ({}, {})


def test_federation_minimisation_at_live_and_offline_writes(monkeypatch, tmp_path) -> None:
    raw = {
        **ADFS,
        "issuerUri": "https://user-marker:pass-marker@sts.contoso.example:8443/adfs/trust?opaque-issuer#private-fragment",
        "passiveSignInUri": "https://sts.contoso.example/adfs/ls/?opaque-passive",
        "activeSignInUri": "https://sts.contoso.example/adfs/active#opaque-active",
        "nextSigningCertificate": CERT_B,
        "unrecognisedField": "private-config-marker",
    }
    client = FakeGraph(lists={"/domains": _domains("contoso.example")}, objects={
        "/domains/contoso.example/federationConfiguration": {"value": [raw]},
    })
    _, live = run_collectors(monkeypatch, tmp_path, client, "domains_hybrid")
    offline = _replay_federation(tmp_path, _raw_section(_ok("contoso.example", **raw)))
    for run_dir in (live, offline):
        for path in run_dir.rglob("*.json"):
            contents = path.read_text(encoding="utf-8")
            for marker in (CERT_A[:40], CERT_B[:40], "user-marker", "pass-marker", "opaque-issuer",
                           "private-fragment", "opaque-passive", "opaque-active", "private-config-marker"):
                assert marker not in contents, path.name
        records = load(run_dir, "normalized/domain_federation_configs.json")["records"]
        [row] = [row for row in records if row["kind"] == "domain_federation_configuration"]
        assert row["issuer_uri"] == "https://sts.contoso.example/adfs/trust"
        assert row["passive_sign_in_uri"] == "https://sts.contoso.example/adfs/ls/"
        assert row["active_sign_in_uri"] == "https://sts.contoso.example/adfs/active"
        assert row["signing_certificate"] == {
            "thumbprint": "5D95D9CFC82099237040197ECA51E2E8193B87BC", "not_before": "2026-01-01T00:00:00Z",
            "not_after": "2027-01-01T00:00:00Z", "subject_hash": "77f419aa6a5a5ccf",
        }


def test_invalid_certificate_summary_fields_are_not_replayed_as_evidence(tmp_path) -> None:
    run_dir = _replay_federation(tmp_path, _raw_section(_ok("contoso.example", signingCertificate={
        **A, "thumbprint": "opaque-summary-marker",
    })))
    assert "opaque-summary-marker" not in (run_dir / "raw/sample_input.json").read_text(encoding="utf-8")
    [row] = [row for row in load(run_dir, "normalized/domain_federation_configs.json")["records"]
             if row["kind"] == "domain_federation_configuration"]
    assert row["status"] == "malformed" and "signing_certificate" not in row


def test_federation_get_matches_its_declared_template_and_optional_permission() -> None:
    client = FakeGraph(lists={"/domains": _domains("contoso.example")}, objects={
        "/domains/contoso.example/federationConfiguration": _config(),
    })
    result = DomainsHybridCollector().run({"client": client})
    [coverage] = [row for row in result.coverage if row["name"] == "federationConfigurations"]
    assert coverage["section_scoped"] is True
    inventory = build_api_call_inventory(
        platform="m365", selected_collectors=["domains_hybrid"], capability_rows=[], coverage_rows=result.coverage,
        data_handling={"read_only": True},
        audit_events=[{"event": "graph.request.started", "details": {
            "method": "GET", "url": "https://graph.microsoft.com/v1.0/domains/contoso.example/federationConfiguration",
        }}],
    )
    [declared] = [row for row in inventory["observed_calls"] if row["name"] == "federationConfigurations"]
    assert declared["method"] == "GET" and declared["api_version"] == "v1.0"
    assert declared["endpoint"] == "/domains/{id}/federationConfiguration"
    assert declared["optional_permissions"] == ["Domain-InternalFederation.Read.All"]
    assert inventory["observed_ledger"]["graph"]["endpoints"][0]["endpoint"] == "/domains/{id}/federationConfiguration"
    assert inventory["observed_ledger"]["outside_declared"]["count"] == 0


def test_fanout_cap_is_section_scoped_in_live_and_offline_bundles(monkeypatch, tmp_path) -> None:
    names = [f"d{n:02d}.example" for n in range(51)]
    client = FakeGraph(lists={"/domains": _domains(*names)}, objects={
        f"/domains/{name}/federationConfiguration": _config() for name in names
    })
    client.token_claims = lambda: {"app_roles": ["Directory.Read.All", "Domain-InternalFederation.Read.All"]}
    _, live = run_collectors(monkeypatch, tmp_path, client, "domains_hybrid")
    raw = load(live, "raw/domains_hybrid.json")["federationConfigurations"]
    offline = _replay_federation(tmp_path, raw)
    assert _ledger_status(live, "domains_hybrid") == {"complete_exact_scope"}
    assert _ledger_status(offline, "domains_hybrid") == {"complete_offline_sample"}
    for run_dir in (live, offline):
        records = load(run_dir, "normalized/domain_federation_configs.json")
        assert federation.coverage({"domain_federation_configs": records}, now=NOW) == (
            {}, {"breach.federation_config_suspicious": "fanout_truncated:1"},
        )


def test_domains_chunks_drive_federation_past_the_inline_sample(monkeypatch, tmp_path) -> None:
    domains = _domains(managed=tuple(f"d{n:02d}.example" for n in range(21))) + _domains("federated.example")
    client = FakeGraph(lists={"/domains": domains}, objects={"/domains/federated.example/federationConfiguration": _config()})
    client.page_size = 20
    _, run_dir = run_collectors(monkeypatch, tmp_path, client, "domains_hybrid")
    assert client.calls.count("pages /domains") == 1
    assert client.calls.count("json /domains/federated.example/federationConfiguration") == 1
    raw = load(run_dir, "raw/domains_hybrid.json")["domains"]
    assert raw["page_count"] == 2 and raw["item_count"] == 22 and raw["chunk_count"] == 2
    assert raw["sample_truncated"] is True and len(raw["value"]) == 20
    assert all((run_dir / chunk).is_file() for chunk in raw["chunk_files"])
    records = load(run_dir, "normalized/domain_hybrid_objects.json")["records"]
    assert any(row.get("domain_name") == "federated.example" or row.get("id") == "federated.example" for row in records)


def test_federation_normalized_path_is_public_in_guard_diagnostics() -> None:
    from azure_tenant_audit.output_redaction import _safe_label

    assert _safe_label(["normalized", "domain_federation_configs.json"]) == "normalized/domain_federation_configs.json"


def test_federation_module_has_no_blank_line_at_eof() -> None:
    source = Path("src/azure_tenant_audit/breach/federation.py").read_bytes()
    assert source.endswith(b"\n") and not source.endswith(b"\n\n")
