from __future__ import annotations

from typing import Any

import pytest

from azure_tenant_audit.collectors.dns_posture import (
    DEFAULT_DKIM_SELECTORS,
    FALLBACK_DKIM_SELECTORS,
    DnsPostureCollector,
)
from azure_tenant_audit.dns_lookup import (
    DohClient,
    DohError,
    collect_domain_posture,
    parse_bimi,
    parse_dmarc,
    parse_mta_sts,
    parse_spf,
)

# ----- Record parsers -----


def test_parse_spf_extracts_mechanisms_and_qualifier() -> None:
    record = parse_spf("v=spf1 include:spf.protection.outlook.com -all")
    assert record is not None
    assert record["version"] == "spf1"
    assert "include:spf.protection.outlook.com" in record["mechanisms"]
    assert record["all_qualifier"] == "-"


def test_parse_spf_returns_none_when_not_spf() -> None:
    assert parse_spf("google-site-verification=abc") is None


def test_parse_spf_handles_missing_all() -> None:
    record = parse_spf("v=spf1 include:spf.protection.outlook.com")
    assert record is not None
    assert record["all_qualifier"] is None


def test_parse_dmarc_extracts_policy_and_aggregate_addresses() -> None:
    record = parse_dmarc("v=DMARC1; p=reject; sp=quarantine; rua=mailto:dmarc@example.com; pct=100")
    assert record is not None
    assert record["policy"] == "reject"
    assert record["subdomain_policy"] == "quarantine"
    assert record["aggregate_addresses"] == ["mailto:dmarc@example.com"]
    assert record["pct"] == 100


def test_parse_dmarc_returns_none_when_missing_marker() -> None:
    assert parse_dmarc("v=spf1 -all") is None


def test_parse_dmarc_handles_p_none_default_pct() -> None:
    record = parse_dmarc("v=DMARC1; p=none")
    assert record is not None
    assert record["policy"] == "none"
    assert record["pct"] == 100  # DMARC default per RFC


def test_parse_mta_sts_extracts_id() -> None:
    record = parse_mta_sts("v=STSv1; id=20231201T000000")
    assert record is not None
    assert record["version"] == "STSv1"
    assert record["id"] == "20231201T000000"


def test_parse_mta_sts_returns_none_when_missing_marker() -> None:
    assert parse_mta_sts("v=spf1 -all") is None


def test_parse_bimi_extracts_logo_and_authority() -> None:
    record = parse_bimi("v=BIMI1; l=https://example.com/logo.svg; a=https://example.com/vmc.pem")
    assert record is not None
    assert record["logo_url"] == "https://example.com/logo.svg"
    assert record["authority_url"] == "https://example.com/vmc.pem"


def test_parse_bimi_returns_none_when_missing_marker() -> None:
    assert parse_bimi("v=DMARC1; p=none") is None


# ----- DoH client -----


class _FakeSession:
    def __init__(self, responses: dict[str, Any]) -> None:
        self.responses = responses
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def get(self, url: str, params: dict[str, Any] | None = None, headers: dict[str, Any] | None = None, timeout: float | None = None):  # noqa: ANN001
        self.calls.append((url, dict(params or {})))
        key = (url, params.get("name") if params else None, params.get("type") if params else None)
        response = self.responses.get(key)
        if response is None:
            response = self.responses.get((params.get("name") if params else None, params.get("type") if params else None))
        if response is None:
            raise AssertionError(f"no fake response for {url} {params}")
        return _FakeResponse(response)


class _FakeResponse:
    def __init__(self, payload: Any, status_code: int = 200) -> None:
        self._payload = payload
        self.status_code = status_code
        self.text = "fake"

    def json(self) -> Any:
        return self._payload

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise RuntimeError(f"http {self.status_code}")


def test_doh_client_query_returns_txt_records() -> None:
    payload = {
        "Status": 0,
        "Answer": [
            {"name": "example.com.", "type": 16, "TTL": 300, "data": "\"v=spf1 -all\""},
        ],
    }
    session = _FakeSession({("example.com", "TXT"): payload})
    client = DohClient(session=session, endpoint="https://dns.example/dns-query")

    records = client.query("example.com", "TXT")

    assert records == ["v=spf1 -all"]


def test_doh_client_query_concatenates_multistring_txt() -> None:
    payload = {
        "Status": 0,
        "Answer": [
            {"name": "_dmarc.example.com.", "type": 16, "data": "\"v=DMARC1; \" \"p=reject\""},
        ],
    }
    session = _FakeSession({("_dmarc.example.com", "TXT"): payload})
    client = DohClient(session=session, endpoint="https://dns.example/dns-query")

    records = client.query("_dmarc.example.com", "TXT")

    assert records == ["v=DMARC1; p=reject"]


def test_doh_client_query_empty_answer_returns_empty_list() -> None:
    payload = {"Status": 0}
    session = _FakeSession({("example.com", "TXT"): payload})
    client = DohClient(session=session, endpoint="https://dns.example/dns-query")

    assert client.query("example.com", "TXT") == []


def test_doh_client_query_raises_doh_error_on_transport_failure() -> None:
    class _BrokenSession:
        def get(self, *args, **kwargs):  # noqa: ANN001
            raise RuntimeError("boom")

    client = DohClient(session=_BrokenSession(), endpoint="https://dns.example/dns-query")
    with pytest.raises(DohError):
        client.query("example.com", "TXT")


# ----- Collector -----


class _GraphClientStub:
    def __init__(self, payload: list[dict[str, Any]] | Exception) -> None:
        self._payload = payload

    def get_all(self, path: str, params: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        if isinstance(self._payload, Exception):
            raise self._payload
        assert path == "/domains"
        return list(self._payload)

    def get_json(self, path: str, params: dict[str, Any] | None = None, full_url: bool = False) -> dict[str, Any]:
        if isinstance(self._payload, Exception):
            raise self._payload
        assert path == "/domains"
        return {"value": list(self._payload)}


class _DnsResolverStub:
    def __init__(self, records: dict[tuple[str, str], list[str]]) -> None:
        self.records = records
        self.queries: list[tuple[str, str]] = []

    def query(self, name: str, record_type: str) -> list[str]:
        self.queries.append((name, record_type))
        return list(self.records.get((name, record_type), []))


def test_dns_posture_collector_returns_assessment_per_domain() -> None:
    domains = [
        {"id": "contoso.com", "isVerified": True, "isDefault": False, "authenticationType": "Managed"},
        {"id": "contoso.onmicrosoft.com", "isVerified": True, "isDefault": True, "authenticationType": "Managed"},
    ]
    resolver = _DnsResolverStub(
        {
            ("contoso.com", "TXT"): ["v=spf1 include:spf.protection.outlook.com -all"],
            ("_dmarc.contoso.com", "TXT"): ["v=DMARC1; p=reject; rua=mailto:dmarc@contoso.com"],
            ("selector1._domainkey.contoso.com", "TXT"): ["v=DKIM1; k=rsa; p=AAAA"],
            ("selector2._domainkey.contoso.com", "TXT"): ["v=DKIM1; k=rsa; p=BBBB"],
            ("_mta-sts.contoso.com", "TXT"): ["v=STSv1; id=20231201T000000"],
            ("default._bimi.contoso.com", "TXT"): [],
            ("contoso.onmicrosoft.com", "TXT"): [],
            ("_dmarc.contoso.onmicrosoft.com", "TXT"): [],
            ("selector1._domainkey.contoso.onmicrosoft.com", "TXT"): [],
            ("selector2._domainkey.contoso.onmicrosoft.com", "TXT"): [],
            ("_mta-sts.contoso.onmicrosoft.com", "TXT"): [],
            ("default._bimi.contoso.onmicrosoft.com", "TXT"): [],
        }
    )

    collector = DnsPostureCollector()
    result = collector.run(
        {
            "client": _GraphClientStub(domains),
            "top": 500,
            "dns_resolver": resolver,
        }
    )

    assert result.status == "ok"
    assessments = result.payload["domainPosture"]["value"]
    assert len(assessments) == 2

    contoso = next(item for item in assessments if item["domain"] == "contoso.com")
    assert contoso["spf"]["present"] is True
    assert contoso["spf"]["all_qualifier"] == "-"
    assert contoso["dmarc"]["present"] is True
    assert contoso["dmarc"]["policy"] == "reject"
    assert contoso["dkim"]["selectors_present"] == ["selector1", "selector2"]
    assert contoso["mta_sts"]["dns_present"] is True
    assert contoso["bimi"]["present"] is False

    onms = next(item for item in assessments if item["domain"] == "contoso.onmicrosoft.com")
    assert onms["managed_by_microsoft"] is True
    assert onms["spf"]["present"] is False


def test_dns_posture_collector_marks_missing_records_for_unprotected_domain() -> None:
    domains = [
        {"id": "naked.example", "isVerified": True, "isDefault": False, "authenticationType": "Managed"},
    ]
    resolver = _DnsResolverStub({})

    collector = DnsPostureCollector()
    result = collector.run({"client": _GraphClientStub(domains), "top": 500, "dns_resolver": resolver})

    assert result.status == "ok"
    record = result.payload["domainPosture"]["value"][0]
    assert record["spf"]["present"] is False
    assert record["dmarc"]["present"] is False
    assert record["dkim"]["selectors_present"] == []
    assert record["mta_sts"]["dns_present"] is False
    assert record["bimi"]["present"] is False


def test_dns_posture_collector_skips_unverified_domains() -> None:
    domains = [
        {"id": "pending.example", "isVerified": False, "isDefault": False, "authenticationType": "Managed"},
        {"id": "live.example", "isVerified": True, "isDefault": False, "authenticationType": "Managed"},
    ]
    resolver = _DnsResolverStub({("live.example", "TXT"): ["v=spf1 -all"]})

    collector = DnsPostureCollector()
    result = collector.run({"client": _GraphClientStub(domains), "top": 500, "dns_resolver": resolver})

    domains_assessed = [item["domain"] for item in result.payload["domainPosture"]["value"]]
    assert domains_assessed == ["live.example"]


def test_record_domains_require_email_service_but_posture_keeps_all_verified() -> None:
    domains = [
        {"id": "sharepoint.example", "isVerified": True, "supportedServices": ["Sharepoint"]},
        {"id": "mail.example", "isVerified": True, "supportedServices": ["Email", "Sharepoint"]},
        {"id": "legacy.example", "isVerified": True},
        {"id": "mixed.example", "isVerified": True, "supportedServices": ["eMaIl"]},
        {"id": "unknown.example", "isVerified": True, "supportedServices": "Sharepoint"},
        {"id": "null.example", "isVerified": True, "supportedServices": None},
        {"id": "empty.example", "isVerified": True, "supportedServices": []},
        {"id": "invalid.example", "isVerified": True, "supportedServices": [None, 1]},
        {"id": "pending.example", "isVerified": False, "supportedServices": ["Email"]},
    ]

    class Graph(_GraphClientStub):
        def get_all(self, path, params=None):
            assert params["$select"] == "id,authenticationType,isDefault,isVerified,isRoot,supportedServices"
            return super().get_all(path, params)

    resolver = _DnsResolverStub({})
    result = DnsPostureCollector().run({"client": Graph(domains), "dns_resolver": resolver})
    assert result.status == "ok"
    assert [r["domain"] for r in result.payload["domainPosture"]["value"]] == [
        entry["id"] for entry in domains if entry["isVerified"]
    ]
    for operation in ("spf_records", "dkim_records", "dmarc_records"):
        assert [r["domain"] for r in result.payload[operation]["value"]] == [
            "mail.example", "legacy.example", "mixed.example", "unknown.example", "null.example",
        ]
    assert ("sharepoint.example", "TXT") in resolver.queries
    assert next(c for c in result.coverage if c["name"] == "posture:sharepoint.example")["status"] == "ok"
    # The dashed selector is record-only; non-mail domains never enter that path.
    assert ("selector1-sharepoint-example._domainkey.sharepoint.example", "TXT") not in resolver.queries


def test_dns_posture_collector_handles_graph_failure_gracefully() -> None:
    from azure_tenant_audit.graph import GraphError

    collector = DnsPostureCollector()
    result = collector.run(
        {
            "client": _GraphClientStub(GraphError("forbidden", status=403, request="/domains")),
            "top": 500,
            "dns_resolver": _DnsResolverStub({}),
        }
    )

    assert result.status == "partial"
    coverage = result.coverage or []
    assert coverage[0]["status"] == "failed"
    assert coverage[0]["error_class"] == "insufficient_permissions"


def test_dns_posture_collector_records_resolver_failures_per_domain() -> None:
    class _BrokenResolver:
        def query(self, name: str, record_type: str) -> list[str]:
            raise DohError("resolver down")

    domains = [{"id": "contoso.com", "isVerified": True, "isDefault": False, "authenticationType": "Managed"}]
    collector = DnsPostureCollector()
    result = collector.run(
        {"client": _GraphClientStub(domains), "top": 500, "dns_resolver": _BrokenResolver()}
    )

    record = result.payload["domainPosture"]["value"][0]
    assert record["resolver_error"] is not None
    # Unknown, never "absent": a resolver failure says nothing about what the domain publishes.
    assert record["spf"]["present"] is None
    assert record["dmarc"]["present"] is None
    assert record["dkim"]["selectors_missing"] == []


# ----- Tiered DKIM probe (A2) -----


def test_dkim_default_selectors_hit_skips_fallback_probes() -> None:
    """When M365 selectors resolve, the fallback list must NOT generate extra DNS queries."""
    resolver = _DnsResolverStub(
        {
            ("contoso.com", "TXT"): ["v=spf1 -all"],
            ("_dmarc.contoso.com", "TXT"): ["v=DMARC1; p=reject"],
            ("_mta-sts.contoso.com", "TXT"): [],
            ("default._bimi.contoso.com", "TXT"): [],
            ("selector1._domainkey.contoso.com", "TXT"): ["v=DKIM1; k=rsa; p=AAAA"],
            ("selector2._domainkey.contoso.com", "TXT"): ["v=DKIM1; k=rsa; p=BBBB"],
        }
    )

    posture = collect_domain_posture(
        "contoso.com",
        resolver,
        dkim_selectors=DEFAULT_DKIM_SELECTORS,
        dkim_fallback_selectors=FALLBACK_DKIM_SELECTORS,
    )

    # Only the M365 DKIM selectors should appear in queries — none of the fallbacks.
    queried_dkim = [
        name for (name, _kind) in resolver.queries if name.endswith("._domainkey.contoso.com")
    ]
    assert queried_dkim == [
        "selector1._domainkey.contoso.com",
        "selector2._domainkey.contoso.com",
    ]
    assert posture["dkim"]["selectors_present"] == ["selector1", "selector2"]


def test_dkim_default_selectors_miss_triggers_fallback_probes() -> None:
    """When M365 selectors miss, every fallback selector must be probed exactly once."""
    resolver = _DnsResolverStub(
        {
            ("contoso.com", "TXT"): [],
            ("_dmarc.contoso.com", "TXT"): [],
            ("_mta-sts.contoso.com", "TXT"): [],
            ("default._bimi.contoso.com", "TXT"): [],
            # All M365 + fallback selectors miss → returns empty per stub default.
        }
    )

    posture = collect_domain_posture(
        "contoso.com",
        resolver,
        dkim_selectors=DEFAULT_DKIM_SELECTORS,
        dkim_fallback_selectors=FALLBACK_DKIM_SELECTORS,
    )

    queried_dkim_selectors = [
        name.split("._domainkey.")[0]
        for (name, _kind) in resolver.queries
        if name.endswith("._domainkey.contoso.com")
    ]
    assert queried_dkim_selectors == [
        *DEFAULT_DKIM_SELECTORS,
        *FALLBACK_DKIM_SELECTORS,
    ]
    assert posture["dkim"]["selectors_present"] == []
    # Missing list must enumerate every probed selector for downstream reporting.
    assert set(posture["dkim"]["selectors_missing"]) == {
        *DEFAULT_DKIM_SELECTORS,
        *FALLBACK_DKIM_SELECTORS,
    }


def test_dkim_fallback_selector_can_resolve() -> None:
    """A non-M365 selector (e.g. ``google``) resolving must be reported as present."""
    resolver = _DnsResolverStub(
        {
            ("contoso.com", "TXT"): [],
            ("_dmarc.contoso.com", "TXT"): [],
            ("_mta-sts.contoso.com", "TXT"): [],
            ("default._bimi.contoso.com", "TXT"): [],
            ("google._domainkey.contoso.com", "TXT"): ["v=DKIM1; k=rsa; p=ZZZZ"],
        }
    )

    posture = collect_domain_posture(
        "contoso.com",
        resolver,
        dkim_selectors=DEFAULT_DKIM_SELECTORS,
        dkim_fallback_selectors=FALLBACK_DKIM_SELECTORS,
    )

    assert posture["dkim"]["selectors_present"] == ["google"]
    # selector_details must surface the resolved key for the auditor.
    assert posture["dkim"]["selector_details"]["google"]["present"] is True


def test_dns_posture_collector_uses_fallback_selectors_by_default() -> None:
    """The collector defaults to FALLBACK_DKIM_SELECTORS when context omits the override."""
    domains = [{"id": "naked.example", "isVerified": True, "isDefault": False, "authenticationType": "Managed"}]
    resolver = _DnsResolverStub({})

    collector = DnsPostureCollector()
    result = collector.run({"client": _GraphClientStub(domains), "top": 500, "dns_resolver": resolver})

    queried_dkim = [
        name.split("._domainkey.")[0]
        for (name, _kind) in resolver.queries
        if "._domainkey.naked.example" in name
    ]
    # Both primary + fallback are probed exactly once each, then the two dashed
    # ScubaGear selectors for the raw dkim_records operation.
    assert queried_dkim == [
        *DEFAULT_DKIM_SELECTORS,
        *FALLBACK_DKIM_SELECTORS,
        "selector1-naked-example",
        "selector2-naked-example",
    ]
    record = result.payload["domainPosture"]["value"][0]
    assert record["dkim"]["selectors_present"] == []


# ----- Each record section is read on its own -----


class _FlakyResolver(_DnsResolverStub):
    """Fails the first ``failures`` questions for each name in ``broken``."""

    def __init__(self, records: dict[tuple[str, str], list[str]], broken: set[str], failures: int = 99) -> None:
        super().__init__(records)
        self.broken = broken
        self.failures = failures

    def query(self, name: str, record_type: str) -> list[str]:
        records = super().query(name, record_type)
        if name in self.broken and self.queries.count((name, record_type)) <= self.failures:
            raise DohError("SERVFAIL")
        return records


def test_a_failed_optional_lookup_keeps_the_answers_of_the_other_sections() -> None:
    from azure_tenant_audit.findings import build_findings
    from azure_tenant_audit.normalize import build_normalized_snapshot

    domains = [{"id": "contoso.com", "isVerified": True, "isDefault": True, "authenticationType": "Managed"}]
    resolver = _FlakyResolver({}, {"default._bimi.contoso.com", "_smtp._tls.contoso.com"})
    result = DnsPostureCollector().run({"client": _GraphClientStub(domains), "top": 500, "dns_resolver": resolver})

    (posture,) = result.payload["domainPosture"]["value"]
    assert posture["resolver_error"] == "SERVFAIL" and posture["unresolved_records"] == ["tls_rpt", "bimi"]
    assert posture["spf"]["present"] is False and posture["dmarc"]["present"] is False
    assert posture["bimi"]["present"] is None and posture["tls_rpt"]["present"] is None
    row = next(item for item in result.coverage if item["name"] == "posture:contoso.com")
    assert (result.status, row["status"], row["error_class"]) == ("partial", "failed", "dns_resolver_error")

    snapshot = build_normalized_snapshot(tenant_name="acme", run_id="r", collector_payloads={"dns_posture": result.payload})
    (record,) = snapshot["dns_posture_objects"]["records"]
    assert record["unresolved_records"] == ["bimi", "tls_rpt"]
    assert record["spf_present"] is False and "tls_rpt_present" not in record and "bimi_present" not in record
    rules = {item["rule_id"] for item in build_findings([], normalized_snapshot=snapshot)}
    assert {"dns_posture.spf_missing", "dns_posture.dmarc_missing", "dns_posture.dkim_missing"} <= rules
    assert "dns_posture.tls_rpt_missing" not in rules


def test_a_posture_lookup_that_fails_once_is_read_on_the_second_try() -> None:
    records = {("contoso.com", "TXT"): ["v=spf1 -all"]}
    posture = collect_domain_posture("contoso.com", _FlakyResolver(records, {"contoso.com"}, failures=1))

    assert posture["resolver_error"] is None and "unresolved_records" not in posture
    assert posture["spf"]["all_qualifier"] == "-"


def test_a_domain_the_resolver_does_not_answer_for_is_not_asked_every_question() -> None:
    resolver = _FlakyResolver({}, {"contoso.com", "_dmarc.contoso.com"})
    posture = collect_domain_posture("contoso.com", resolver)

    # SPF and then DMARC, each asked once more after the first failure, and nothing else.
    assert resolver.queries == [("contoso.com", "TXT")] * 2 + [("_dmarc.contoso.com", "TXT")] * 2
    assert sorted(posture["unresolved_records"]) == ["bimi", "dkim", "dmarc", "mta_sts", "spf", "tls_rpt"]


def test_a_failed_dkim_selector_is_unknown_only_when_no_other_selector_has_a_key() -> None:
    broken = {"selector1._domainkey.contoso.com"}
    key = {("selector2._domainkey.contoso.com", "TXT"): ["v=DKIM1; k=rsa; p=AAAA"]}

    found = collect_domain_posture("contoso.com", _FlakyResolver(key, broken))
    assert found["resolver_error"] is None
    assert found["dkim"]["selectors_present"] == ["selector2"] and found["dkim"]["selectors_unresolved"] == ["selector1"]

    unknown = collect_domain_posture("contoso.com", _FlakyResolver({}, broken))
    assert unknown["unresolved_records"] == ["dkim"] and unknown["dkim"]["selectors_missing"] == []


# ----- A parent's DMARC record applies to a subdomain without its own -----


@pytest.mark.parametrize(("parent", "rules"), [
    ("v=DMARC1; p=reject; rua=mailto:d@contoso.com; ruf=mailto:d@contoso.com", set()),
    ("v=DMARC1; p=none; sp=reject; rua=mailto:d@contoso.com; ruf=mailto:d@contoso.com", set()),
    ("v=DMARC1; p=reject; sp=none; rua=mailto:d@contoso.com; ruf=mailto:d@contoso.com", {"dmarc_monitor_only"}),
    ("v=DMARC1; p=reject; sp=quarantine; rua=mailto:d@contoso.com; ruf=mailto:d@contoso.com", {"dmarc_not_reject"}),
    ("v=DMARC1; p=reject; sp=rejct; rua=mailto:d@contoso.com; ruf=mailto:d@contoso.com", {"dmarc_monitor_only"}),
    (None, {"dmarc_missing"}),
])
def test_a_subdomain_is_judged_by_the_dmarc_policy_it_inherits(parent: str | None, rules: set[str]) -> None:
    from azure_tenant_audit.findings import build_findings
    from azure_tenant_audit.normalize import build_normalized_snapshot

    records = {("_dmarc.contoso.com", "TXT"): [parent]} if parent else {}
    posture = collect_domain_posture("mail.contoso.com", _DnsResolverStub(records))

    if parent:
        assert posture["dmarc"]["inherited"] is True and posture["dmarc"]["query_name"] == "_dmarc.contoso.com"
    snapshot = build_normalized_snapshot(
        tenant_name="acme", run_id="r", collector_payloads={"dns_posture": {"domainPosture": {"value": [posture]}}})
    found = {item["rule_id"].split(".", 1)[1] for item in build_findings([], normalized_snapshot=snapshot)}
    assert {rule for rule in found if rule.startswith("dmarc_")} == rules


def test_a_domains_own_dmarc_record_is_never_replaced_by_the_parents() -> None:
    parent = {("_dmarc.contoso.com", "TXT"): ["v=DMARC1; p=reject"]}
    for own in (["v=DMARC1; p=none"], ["v=DMARC1; p=none", "v=DMARC1; p=reject"]):
        resolver = _DnsResolverStub({**parent, ("_dmarc.mail.contoso.com", "TXT"): own})
        dmarc = collect_domain_posture("mail.contoso.com", resolver)["dmarc"]
        assert "inherited" not in dmarc and ("_dmarc.contoso.com", "TXT") not in resolver.queries


def test_an_unread_parent_leaves_the_dmarc_of_a_subdomain_unknown() -> None:
    posture = collect_domain_posture("mail.contoso.com", _FlakyResolver({}, {"_dmarc.contoso.com"}))

    assert posture["dmarc"]["present"] is None and posture["unresolved_records"] == ["dmarc"]


# ----- Records that senders ignore -----


@pytest.mark.parametrize("records", [
    ["v=STSv1"], ["v=STSv1; id="], ["v=STSv1; id=2026-01-01"], ["id=1; v=STSv1"], ["v=stsv1; id=1"],
    ["v=STSv1; id=1", "v=STSv1; id=2"],
])
def test_an_mta_sts_record_senders_ignore_is_invalid_not_published(records: list[str]) -> None:
    mta_sts = collect_domain_posture("contoso.com", _DnsResolverStub({("_mta-sts.contoso.com", "TXT"): records}))["mta_sts"]

    assert mta_sts["dns_present"] is False and mta_sts["record_invalid"] is True


@pytest.mark.parametrize("records", [
    ["v=TLSRPTv1"], ["v=TLSRPTv1; rua="], ["v=TLSRPTv1; rua=tls@contoso.com"],
    ["v=TLSRPTv1; rua=mailto:a@contoso.com", "v=TLSRPTv1; rua=mailto:b@contoso.com"],
])
def test_a_tls_rpt_record_without_one_usable_address_is_invalid_not_published(records: list[str]) -> None:
    tls_rpt = collect_domain_posture("contoso.com", _DnsResolverStub({("_smtp._tls.contoso.com", "TXT"): records}))["tls_rpt"]

    assert tls_rpt["present"] is False and tls_rpt["record_invalid"] is True


def test_invalid_transport_records_are_reported_as_invalid() -> None:
    from azure_tenant_audit.findings import build_findings
    from azure_tenant_audit.normalize import build_normalized_snapshot

    posture = collect_domain_posture("contoso.com", _DnsResolverStub({
        ("_mta-sts.contoso.com", "TXT"): ["v=STSv1"], ("_smtp._tls.contoso.com", "TXT"): ["v=TLSRPTv1"]}))
    snapshot = build_normalized_snapshot(
        tenant_name="acme", run_id="r", collector_payloads={"dns_posture": {"domainPosture": {"value": [posture]}}})
    found = {item["rule_id"]: item for item in build_findings([], normalized_snapshot=snapshot)}

    for rule in ("dns_posture.mta_sts_missing", "dns_posture.tls_rpt_missing"):
        assert found[rule]["returned_value"] == "invalid_record" and "not valid" in found[rule]["title"]


@pytest.mark.parametrize("as_generator", [False, True])
def test_every_domain_is_asked_for_the_same_dkim_selectors(as_generator: bool) -> None:
    names = ("contoso.com", "fabrikam.com")
    domains = [{"id": name, "isVerified": True, "isDefault": False, "authenticationType": "Managed"} for name in names]
    # contoso.com has no key under a primary selector, so its fallback selectors are asked too.
    resolver = _DnsResolverStub({("own2._domainkey.fabrikam.com", "TXT"): ["v=DKIM1; k=rsa; p=AAAA"]})
    selectors = {"dkim_selectors": ("own2", "own1"), "dkim_fallback_selectors": ("spare1", "spare2")}
    if as_generator:
        selectors = {key: (name for name in value) for key, value in selectors.items()}  # type: ignore[misc]

    result = DnsPostureCollector().run({"client": _GraphClientStub(domains), "dns_resolver": resolver, **selectors})

    asked = {name: [query.split(".")[0] for query, _type in resolver.queries
                    if query.endswith(f"_domainkey.{name}") and not query.startswith("selector")] for name in names}
    assert asked == {"contoso.com": ["own2", "own1", "spare1", "spare2"], "fabrikam.com": ["own2", "own1"]}
    first, second = result.payload["domainPosture"]["value"]
    assert first["dkim"]["selectors_missing"] == ["own2", "own1", "spare1", "spare2"]
    assert second["dkim"]["selectors_present"] == ["own2"]
