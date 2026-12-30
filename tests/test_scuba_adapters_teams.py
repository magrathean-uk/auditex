"""Offline Teams rule-view contracts, including the unchanged model shape gate."""
import json
from collections import Counter
from copy import deepcopy
from pathlib import Path

import pytest

from auditex.rule_assessment import canonical
from auditex.scuba_projection import project_run
from azure_tenant_audit.collection_markers import NOT_COLLECTED
from azure_tenant_audit.value_rules import assess

OPERATIONS = {
    "broadcast_policies": "broadcastPolicies",
    "client_configuration": "clientConfiguration",
    "app_policies": "appPermissionPolicies",
    "federation_configuration": "tenantFederationConfiguration",
}
VALID = {
    "broadcast_policies": {"Identity": "Global", "BroadcastRecordingMode": "AlwaysDisabled"},
    "client_configuration": {"Identity": "Global", "AllowEmailIntoChannel": False},
    "app_policies": {"Identity": "Global", "DefaultCatalogAppsType": "AllowedAppList",
                     "GlobalCatalogAppsType": "AllowedAppList", "PrivateCatalogAppsType": "AllowedAppList"},
    "federation_configuration": {"Identity": "Global", "AllowFederatedUsers": True,
                                 "AllowTeamsConsumer": False, "AllowTeamsConsumerInbound": False,
                                 "AllowedDomains": [], "CustomizeFederation": False},
}
FIXTURE = json.loads((Path(__file__).parent / "fixtures/teams-rule-vectors-v39.json").read_text())
# Names of list values that the adapter passes through without telling them apart.
ORDINARY_VALUES = {"AlwaysDisabled", "AlwaysEnabled", "UserOverride", "AllowedAppList", "BlockedAppList"}


def _input_shape(value, key=None):
    """A value with the ordinary list values and the names counted as one."""
    if isinstance(value, dict):
        return {k: _input_shape(v, k) for k, v in value.items()}
    if isinstance(value, list):
        return [_input_shape(v, key) for v in value]
    if isinstance(value, str) and value:
        if value in ORDINARY_VALUES:
            return "<value>"
        if key in {"Identity", "AllowedDomain"}:
            return "<name>"
    return value


def _section_shape(section, rows):
    """The input as the adapter sees it: of each row, only the fields it reads."""
    if isinstance(rows, list):
        rows = [{k: v for k, v in row.items() if k in VALID[section]} if isinstance(row, dict) else row for row in rows]
    return json.dumps(_input_shape(rows), sort_keys=True)


# The adapter does not see which policy a vector was built for, so one vector for each input shape is enough.
_FIRST_OF_SHAPE = {}
for _row in FIXTURE["vectors"]:
    for _section in OPERATIONS:
        if _section in _row["sections"]:
            _shape = _section_shape(_section, _row["sections"][_section])
            _FIRST_OF_SHAPE.setdefault((_section, _shape), (_row, _section))
CASES = list(_FIRST_OF_SHAPE.values())
SENTINEL = "Domain=<withheld>"
PARTNERS = ["partner-one.invalid", "partner-two.invalid"]


def write(root, path, payload):
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(payload) + '\n')


def operation(root, collector, name, rows, **metadata):
    path = root / f'raw/{collector}.json'
    payload = json.loads(path.read_text()) if path.exists() else {}
    payload[name] = {'value': rows, 'status': 'ok', **metadata}
    write(root, f'raw/{collector}.json', payload)


@pytest.fixture
def bundle(tmp_path):
    write(tmp_path, "run-manifest.json", {
        "run_id": "synthetic-run", "platform": "m365",
        "tenant_id": "11111111-1111-4111-8111-111111111111",
        "graph_endpoint": "https://graph.microsoft.com/v1.0",
    })
    return tmp_path


def put(root, section, rows):
    operation(root, "teams_policy", OPERATIONS[section], rows)


def expected_rows(section, rows):
    """Independent fixture oracle for field presence and scalar types.

    Federation vectors include REST lists and the exact open cmdlet marker.
    This deliberately does not call adapter helpers.
    """
    if not isinstance(rows, list):
        return NOT_COLLECTED
    result = []
    for row in rows:
        required = VALID[section].keys() - {"CustomizeFederation"}
        if not isinstance(row, dict) or not required <= row.keys():
            return NOT_COLLECTED
        item = {field: row.get(field) for field in VALID[section]}
        for field, value in item.items():
            if field == "CustomizeFederation":
                continue
            if field == "AllowedDomains":
                if value == "AllowAllKnownDomains" or value == {}:
                    item[field] = []
                    continue
                if not isinstance(value, list):
                    return NOT_COLLECTED
                if any(not isinstance(entry, dict) or not isinstance(entry.get("AllowedDomain"), list)
                       or not entry["AllowedDomain"] for entry in value):
                    return NOT_COLLECTED
                total = sum(len(entry["AllowedDomain"]) for entry in value)
                item[field] = [{"AllowedDomain": [SENTINEL] * total}] if total else []
            elif field == "Identity" and section == "client_configuration":
                if value is not None and not isinstance(value, str):
                    return NOT_COLLECTED
            elif isinstance(VALID[section][field], bool):
                if type(value) is not bool:
                    return NOT_COLLECTED
            elif not isinstance(value, str) or not value:
                return NOT_COLLECTED
        result.append(item)
    return result


@pytest.mark.parametrize("row,section", CASES,
                         ids=[f"{row['vector_id']}:{section}" for row, section in CASES])
def test_rule_vectors(bundle, row, section):
    rows = row["sections"][section]
    put(bundle, section, rows)
    p = project_run(bundle, redact=False)
    assert p.rule_sections[section] == expected_rows(section, rows)
    # No model shape digest exists, even when the rule view holds valid data.
    assert p[section] == NOT_COLLECTED
    assert p.report["sections"][section]["reason"] == "incomplete_shape"


@pytest.mark.parametrize("raw,expected", [
    ([], []),
    ([{"AllowedDomain": ["Domain=" + PARTNERS[0]]},
      {"AllowedDomain": ["Domain=" + PARTNERS[1], "Domain=" + PARTNERS[0]]}],
     [{"AllowedDomain": [SENTINEL] * 3}]),
    ({}, []),
    ({"AllowedDomain": PARTNERS}, [{"AllowedDomain": [SENTINEL] * 2}]),
    ({"AllowedDomain": [{"Domain": PARTNERS[0]}]}, [{"AllowedDomain": [SENTINEL]}]),
    ([{"AllowedDomain": [{"Domain": PARTNERS[0], "domain": PARTNERS[0].upper()}]}], [{"AllowedDomain": [SENTINEL]}]),
    ([{"AllowedDomain": [{"Domain": PARTNERS[0], "domain": PARTNERS[1]}]}], NOT_COLLECTED),
    ({"AllowedDomains": PARTNERS}, [{"AllowedDomain": [SENTINEL] * 2}]),
    ({"Domains": PARTNERS}, [{"AllowedDomain": [SENTINEL] * 2}]),
    ({"Domain": PARTNERS[0]}, [{"AllowedDomain": [SENTINEL]}]),
    ({"AllowedDomainsAsAList": PARTNERS}, [{"AllowedDomain": [SENTINEL] * 2}]),
    ({" allowed-domain ": PARTNERS}, [{"AllowedDomain": [SENTINEL] * 2}]),
    ({"AllowedDomain": PARTNERS, "Domains": [PARTNERS[1].upper(), f"Domain={PARTNERS[0]}"]},
     [{"AllowedDomain": [SENTINEL] * 2}]),
    ({"AllowedDomain": PARTNERS, "Domain": "*.partner-one.invalid"}, NOT_COLLECTED),
    ({"AllowedDomain": [PARTNERS[0]], "Domain": PARTNERS[1]}, NOT_COLLECTED),
    ({"Domain": PARTNERS[1], "AllowedDomain": [PARTNERS[0]]}, NOT_COLLECTED),
    ({"AllowedDomain": [PARTNERS[0]], "Domains": None}, NOT_COLLECTED),
    ({"Domains": None, "AllowedDomain": [PARTNERS[0]]}, NOT_COLLECTED),
    ({"AllowedDomain": []}, NOT_COLLECTED),
    ({"AllowedDomain": None, "Description": "AllowAllKnownDomains"}, NOT_COLLECTED),
    ({"AllowAllKnownDomains": {}}, NOT_COLLECTED),
    ({"Unrecognised": "partner.invalid AllowAllKnownDomains"}, NOT_COLLECTED),
    ({"Description": "allowallknowndomains.partner.invalid"}, NOT_COLLECTED),
    ({"AllowedDomain": ["AllowAllKnownDomains"]}, NOT_COLLECTED),
    ({"AllowedDomain": "AllowAllKnownDomains"}, NOT_COLLECTED),
    ("AllowAllKnownDomains", []),
    ("allowallknowndomains", []),
    (" \tALLOWALLKNOWNDOMAINS\n", []),
    (None, NOT_COLLECTED),
    (7, NOT_COLLECTED),
    (True, NOT_COLLECTED),
    (" ", NOT_COLLECTED),
    (", ".join(PARTNERS), NOT_COLLECTED),
    ("allowallknowndomains.partner.invalid", NOT_COLLECTED),
    ("partner.invalid, AllowAllKnownDomains", NOT_COLLECTED),
    ([{"AllowedDomain": ["AllowAllKnownDomains"]}], NOT_COLLECTED),
    ([{"AllowedDomain": [" \tALLOWALLKNOWNDOMAINS\n"]}], NOT_COLLECTED),
    ([{"AllowedDomain": [PARTNERS[0], "AllowAllKnownDomains"]}], NOT_COLLECTED),
    ([{"AllowedDomain": [PARTNERS[0], None]}], NOT_COLLECTED),
    ([{"AllowedDomain": [" "]}], NOT_COLLECTED),
    ([{"AllowedDomain": [False]}], NOT_COLLECTED),
    ([{"AllowedDomain": [{}]}], NOT_COLLECTED),
    ([{"AllowedDomain": ["Domain="]}], NOT_COLLECTED),
    ([{"AllowedDomain": ["Domain=AllowAllKnownDomains"]}], NOT_COLLECTED),
    ([{"AllowedDomain": ["bad..invalid"]}], NOT_COLLECTED),
    ([{"AllowedDomain": ["*.partner-one.invalid"]}], [{"AllowedDomain": [SENTINEL]}]),
    ({"AllowedDomain": [PARTNERS[0], None]}, NOT_COLLECTED),
    ({"AllowedDomain": [PARTNERS[0], " "]}, NOT_COLLECTED),
    ({"AllowedDomain": [False]}, NOT_COLLECTED),
    ({"AllowedDomain": [{}]}, NOT_COLLECTED),
    ([{"AllowedDomain": [PARTNERS[0]], "Domains": [PARTNERS[1]]}], NOT_COLLECTED),
    ([{"AllowedDomain": ["allowallknowndomains.partner.invalid"]}],
     [{"AllowedDomain": [SENTINEL]}]),
    ([{"AllowedDomain": []}], NOT_COLLECTED),
    ([{"AllowedDomain": [PARTNERS[0]]}, {"AllowedDomain": []}], NOT_COLLECTED),
    ([PARTNERS[0]], NOT_COLLECTED),
    ([None], NOT_COLLECTED),
    ([{"AllowedDomain": [PARTNERS[0]]}, None], NOT_COLLECTED),
    ([{"AllowedDomain": [PARTNERS[0]]}, PARTNERS[1]], NOT_COLLECTED),
    ([{}], NOT_COLLECTED),
    ([{"AllowedDomain": PARTNERS[0]}], NOT_COLLECTED),
    ({"Unrecognised": PARTNERS}, NOT_COLLECTED),
])
def test_allowed_domains_contract_and_privacy(bundle, raw, expected):
    row = {**VALID["federation_configuration"], "AllowedDomains": raw}
    put(bundle, "federation_configuration", [row])
    p = project_run(bundle, redact=False)
    actual = p.rule_sections["federation_configuration"]
    if expected == NOT_COLLECTED:
        assert actual == NOT_COLLECTED
        assert p.report["sections"]["federation_configuration"]["reason"] == "incomplete_shape"
    else:
        assert actual == [{**row, "AllowedDomains": expected}]
    sections = {**p.rule_sections, "scuba_config": {"M365Environment": "commercial"}}
    verdict = "not_assessed" if expected == NOT_COLLECTED else "met" if expected else "not_met"
    assert assess("MS.TEAMS.2.1v2", sections)["verdict"] == verdict
    for partner in PARTNERS:
        assert partner not in canonical(p)
        assert partner not in json.dumps(p.report)
        assert partner not in canonical(p.rule_sections)


# CustomizeFederation is optional: a run that did not read it says null and the rule answers not assessed.
GAPS = [(section, field) for section, row in VALID.items() for field in row if field != "CustomizeFederation"]


@pytest.mark.parametrize("section,field", GAPS)
def test_required_key_gaps_withhold_whole_section(bundle, section, field):
    row = deepcopy(VALID[section])
    del row[field]
    put(bundle, section, [VALID[section], row])
    p = project_run(bundle, redact=False)
    assert p.rule_sections[section] == NOT_COLLECTED
    detail = p.report["sections"][section]
    assert detail["reason"] == "incomplete_shape"
    assert detail["detail"] == {"field": field, "kind": "missing_field"}


def _bad_values(section, field):
    if isinstance(VALID[section][field], bool):
        return [None, "false", 0, 1, [], {}]
    if section == "client_configuration":
        return [False, 1, [], {}]
    return [None, "", False, 1, [], {}]


# A required name, an optional name and a switch meet every bad value; each other field meets one, in turn.
EVERY_BAD_VALUE = [("broadcast_policies", "Identity"), ("client_configuration", "Identity"),
                   ("client_configuration", "AllowEmailIntoChannel")]
SCALARS = [(section, field) for section, row in VALID.items() for field in row
           if field not in {"AllowedDomains", "CustomizeFederation"}]
ONE_BAD_VALUE = [scalar for scalar in SCALARS if scalar not in EVERY_BAD_VALUE]
BAD_TYPES = [
    (section, field, value)
    for section, field in SCALARS
    for value in (_bad_values(section, field) if (section, field) in EVERY_BAD_VALUE else
                  [_bad_values(section, field)[ONE_BAD_VALUE.index((section, field)) % 6]])
]


@pytest.mark.parametrize("section,field,value", BAD_TYPES)
def test_invalid_scalar_types_withhold(bundle, section, field, value):
    put(bundle, section, [{**VALID[section], field: value}])
    p = project_run(bundle, redact=False)
    assert p.rule_sections[section] == NOT_COLLECTED
    assert p.report["sections"][section]["reason"] == "incomplete_shape"


@pytest.mark.parametrize("section", OPERATIONS)
@pytest.mark.parametrize("metadata", [
    {"error": "Injected Private Error"},
    {"error_class": "permission_denied"},
    {"error": "Injected Private Error", "error_class": "permission_denied"},
])
def test_failed_operation_withholds_only_its_section(bundle, section, metadata):
    for other, row in VALID.items():
        put(bundle, other, [row])
    operation(bundle, "teams_policy", OPERATIONS[section], [VALID[section]], **metadata)
    p = project_run(bundle, redact=False)
    assert p.rule_sections[section] == NOT_COLLECTED
    assert p.report["sections"][section]["reason"] == "collector_error"
    for other, row in VALID.items():
        if other != section:
            assert p.rule_sections[other] == [row]
    assert "Injected Private Error" not in canonical(p.report)


def test_coverage_attribution_keeps_other_operation(bundle):
    for section, row in VALID.items():
        put(bundle, section, [row])
    write(bundle, "coverage.json", [
        {"collector": "teams_policy", "name": "broadcastPolicies", "status": "failed"},
    ])
    p = project_run(bundle, redact=False)
    assert p.rule_sections["broadcast_policies"] == NOT_COLLECTED
    assert p.report["sections"]["broadcast_policies"]["reason"] == "incomplete_shape"
    for section in set(OPERATIONS) - {"broadcast_policies"}:
        assert p.rule_sections[section] == [VALID[section]]


@pytest.mark.parametrize("section", OPERATIONS)
def test_extra_field_records_name_without_private_value(bundle, section):
    put(bundle, section, [{**VALID[section], "UnexpectedPersonName": "Injected Private Person"}])
    p = project_run(bundle, redact=False)
    assert p.rule_sections[section] == [VALID[section]]
    assert p.report["sections"][section]["ignored_fields"] == ["UnexpectedPersonName"]
    assert "Injected Private Person" not in canonical(p)
    assert "Injected Private Person" not in json.dumps(p.report)
    assert "Injected Private Person" not in canonical(p.rule_sections)


@pytest.mark.parametrize("section", OPERATIONS)
def test_normalised_rows_are_never_a_fallback(bundle, section):
    write(bundle, "normalized/teams_policy_objects.json", {"records": [
        {**VALID[section], "source_name": OPERATIONS[section]},
    ]})
    p = project_run(bundle, redact=False)
    assert p.rule_sections[section] == NOT_COLLECTED
    assert p.report["sections"][section]["reason"] == "missing_artifact"


def test_fixture_hygiene_and_provenance():
    text = canonical(FIXTURE)
    import re

    assert "@" not in text
    assert not re.search(r"\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b", text, re.I)
    # Inspect evidence only; the metadata intentionally names the source file.
    domains = set(re.findall(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b", canonical([
        row["sections"] for row in FIXTURE["vectors"]])))
    assert domains == {"test365.some.domain.com"}
    assert len(FIXTURE["vectors"]) == 471
    assert sum(row["vector_id"].startswith("constructed:") for row in FIXTURE["vectors"]) == 459
    assert FIXTURE["_meta"]["spec_version"] == "3.9.1 FINAL"
    for section, kinds in FIXTURE["_meta"]["source_coverage"].items():
        actual = {row["vector_id"].split(":", 1)[0] for row in FIXTURE["vectors"]
                  if section in row["sections"]}
        assert actual == set(kinds)


def test_fixture_allowed_origins():
    vectors = FIXTURE["vectors"]
    ids = [row["vector_id"] for row in vectors]
    assert len(set(ids)) == len(ids)
    counts = Counter(vector_id.split(":", 1)[0] for vector_id in ids)
    assert counts == FIXTURE["_meta"]["origin_counts"] == {
        "constructed": 459, "pack-train": 6, "pack-validation": 6,
    }
    allowed = {
        "constructed": {"source_file": "constructed by build_vectors.py", "split": None},
        "pack-train": {"source_file": "20261030-oracle-pack-v10/.../approved-cases.jsonl", "split": "train"},
        "pack-validation": {"source_file": "20261030-oracle-pack-v10/.../approved-cases.jsonl", "split": "validation"},
        "packlic-train": {"source_file": "20261030-oracle-pack-v10/.../approved-cases.jsonl", "split": "train"},
    }
    assert set(FIXTURE["_meta"]["origins"]) == set(counts)
    for kind, origin in FIXTURE["_meta"]["origins"].items():
        assert origin == allowed[kind]
    assert FIXTURE["_meta"]["provenance"] == (
        "constructed rows and pack train and validation rows from v3.9.1; "
        "held-out test and pilot rows excluded"
    )
    assert not any(":v38_" in vector_id for vector_id in ids)
    replacement = next(row for row in vectors
                       if row["vector_id"] == "pack-train:scuba-teams-ms-teams-5-1v2-a133783860")
    assert replacement["policy"] == "MS.TEAMS.5.1v2"
    assert replacement["rule_reason_code"] == "required_evidence_section_not_collected"
    assert replacement["rule_verdict"] == "not_assessed"
    assert replacement["sections"]["app_policies"] == NOT_COLLECTED


@pytest.mark.parametrize("customize, verdict", [(False, "met"), (True, "not_assessed"), (None, "not_assessed"), ("absent", "not_assessed")])
def test_an_allow_list_a_user_policy_may_replace_is_not_a_pass(bundle, customize, verdict):
    row = {**VALID["federation_configuration"], "AllowedDomains": [{"AllowedDomain": ["Domain=" + PARTNERS[0]]}], "CustomizeFederation": customize}
    if customize == "absent":
        del row["CustomizeFederation"]
    put(bundle, "federation_configuration", [row])
    sections = {**project_run(bundle, redact=False).rule_sections, "scuba_config": {"M365Environment": "commercial"}}
    assert assess("MS.TEAMS.2.1v2", sections)["verdict"] == verdict
    # Open to every domain stays a finding whatever the user policies say.
    put(bundle, "federation_configuration", [{**row, "AllowedDomains": "AllowAllKnownDomains"}])
    sections = {**project_run(bundle, redact=False).rule_sections, "scuba_config": {"M365Environment": "commercial"}}
    assert assess("MS.TEAMS.2.1v2", sections)["verdict"] == "not_met"
