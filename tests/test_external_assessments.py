"""Own synthetic cases using the inspected external export shapes, not source data."""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

import pytest

from auditex.external_assessments import import_assessment, validate_assessment

TENANT = "11111111-2222-4333-8444-555555555555"
OTHER = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
TIME = "2026-10-18T10:00:00Z"


def _write(tmp_path: Path, payload: object, *, encoding: str = "utf-8") -> Path:
    path = tmp_path / "assessment.json"
    path.write_text(json.dumps(payload), encoding=encoding)
    return path


def _maester(results: tuple[str, ...] = ("Passed",)) -> dict:
    # ConvertTo-MtMaesterResult.ps1: top-level run metadata + Tests rows.
    return {
        "TenantId": TENANT, "CurrentVersion": "2.3.0", "ExecutedAt": TIME,
        "MgContext": {"TenantId": TENANT, "Account": "operator@example.com", "AccessToken": "do-not-copy"},
        "Tests": [{"Id": f"CISA.MS.AAD.3.{index + 1}", "Title": "Require strong authentication",
                   "Result": status, "Severity": "High", "ScriptBlock": "do not execute",
                   "ResultDetail": {"RelatedObjects": [{"Id": "principal-1", "DisplayName": "Example"}]}}
                  for index, status in enumerate(results)],
    }


def _scuba(results: tuple[str, ...] = ("Pass",)) -> dict:
    # Sample-Reports/ScubaResults_*.json: product -> groups -> Controls.
    return {
        "MetaData": {"TenantId": TENANT, "Tool": "ScubaGear", "ToolVersion": "1.8.0", "TimestampZulu": TIME},
        "Results": {"AAD/identity~checks": [{"GroupName": "Authentication", "Controls": [
            {"Control ID": f"MS.AAD.3.{index + 1}v1", "Requirement": "Require MFA.<div>badge text</div>",
             "Result": status, "Criticality": "Shall", "Details": "Raw collection detail"}
            for index, status in enumerate(results)
        ]}]},
        "Raw": {"access_token": "never copied"},
    }


def _monkey(status: str = "pass", *, provider: str = "Microsoft365") -> dict:
    # monkeyoutput/Get-OcsfDetectionFindingObject + Get-CloudObject writers.
    return {
        "metadata": {"product": {"name": "Monkey365", "version": "1.0.0"}, "version": "1.1.0"},
        "findingInfo": {"id": "Monkey365-synthetic-check-1", "title": "Review privileged access"},
        "cloud": {"provider": provider, "organization": {"id": TENANT, "name": "Customer"},
                  "account": {"id": TENANT, "name": "Customer"}},
        "time": TIME, "statusCode": status, "status": "New", "severity": "High",
        "resources": {"id": "principal-1", "data": {"access_token": "not copied"}},
        "unmapped": {"ruleId": "internal-check", "pluginId": "collector-1"},
    }


def _resolve(payload: object, pointer: str) -> object:
    current = payload
    for part in pointer.split("/")[1:] if pointer else []:
        part = part.replace("~1", "/").replace("~0", "~")
        current = current[int(part)] if isinstance(current, list) else current[part]
    return current


@pytest.mark.parametrize("source", ["maester", "scubagear", "monkey365"])
def test_shipped_example_is_found_outside_a_checkout(source: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    example = f"examples/sample_audit_bundle/external_{source}.json"
    assert import_assessment(source, example)["provenance"]["input_name"] == f"external_{source}.json"
    own = tmp_path / example
    own.parent.mkdir(parents=True)
    own.write_text("[", encoding="utf-8")
    with pytest.raises(ValueError, match="valid JSON"):
        import_assessment(source, example)


def test_maester_preserves_nondecisive_states_and_strips_context(tmp_path: Path) -> None:
    payload = _maester(("Passed", "Failed", "Skipped", "Investigate", "Error", "NotRun", "FutureResult"))
    path = _write(tmp_path, payload)
    result = import_assessment("maester", path)
    assert [check["status"] for check in result["checks"]] == ["pass", "fail", "unknown", "unknown", "error", "unknown", "unknown"]
    assert result["tenant_id"] == TENANT
    assert result["source_version"] == "2.3.0"
    assert result["checks"][0]["resource_ids"] == ["principal-1"]
    assert result["checks"][0]["control_ids"] == ["CISA.MS.AAD.3.1"]
    assert result["provenance"]["identity_source"] == "source"
    encoded = json.dumps(result)
    assert "do-not-copy" not in encoded and "ScriptBlock" not in encoded and "Account" not in encoded


@pytest.mark.parametrize("variant", ["same", "control", "resource"])
def test_imported_ids_stay_exact_through_external_comparison(tmp_path: Path, variant: str) -> None:
    from auditex.assessment_review import compare_external_assessments

    paths = []
    for index in range(2):
        payload = _maester()
        row = payload["Tests"][0]
        row["Title"] = f"Synthetic assessment {index}"
        check = row["Id"] + (" " if index and variant == "control" else "")
        resource = " principal-1" if index and variant == "resource" else "principal-1"
        row["Id"] = check
        row["ResultDetail"]["RelatedObjects"][0]["Id"] = resource
        normalized = import_assessment("maester", _write(tmp_path, payload))
        item, = normalized["checks"]
        assert (item["id"], item["control_ids"], item["resource_ids"]) == (check, [check], [resource])
        path = tmp_path / f"imported-{index}.json"
        path.write_text(json.dumps(normalized), encoding="utf-8")
        paths.append(path)
    result = compare_external_assessments(paths)
    assert result["summary"]["agreement_pair_count"] == (1 if variant == "same" else 0)
    assert result["summary"]["disagreement_pair_count"] == 0
    assert bool(result["coverage_gaps"]) is (variant != "same")


@pytest.mark.parametrize("reverse", [False, True])
def test_monkey_assessment_time_uses_the_latest_utc_instant(tmp_path: Path, reverse: bool) -> None:
    rows = [
        {**_monkey(), "time": "2026-10-18T10:00:00Z"},
        {**_monkey(), "time": "2026-10-18T12:00:00.5+02:00"},
        {**_monkey(), "time": "2026-10-18T09:59:59.999Z"},
        {**_monkey(), "time": None},
    ]
    result = import_assessment("monkey365", _write(tmp_path, rows[::-1] if reverse else rows))
    assert result["assessed_at"] == "2026-10-18T10:00:00.500000Z"
    assert import_assessment("monkey365", _write(tmp_path, rows[-1]))["assessed_at"] is None


def test_scuba_manual_na_and_omissions_are_unknown_not_pass(tmp_path: Path) -> None:
    payload = _scuba(("Pass", "Fail", "Warning", "N/A", "Omitted", "Error", "-", "Incorrect Result"))
    result = import_assessment("scubagear", _write(tmp_path, payload, encoding="utf-8-sig"))
    assert [check["status"] for check in result["checks"]] == ["pass", "fail", "fail", "unknown", "unknown", "error", "unknown", "unknown"]
    assert result["checks"][0]["title"] == "Require MFA."
    assert result["checks"][0]["severity"] == "unknown"  # SHALL is not a risk severity.
    assert result["checks"][0]["control_ids"] == ["MS.AAD.3.1v1"]
    ref = result["checks"][0]["evidence_refs"][0]
    assert ref["json_pointer"] == "/Results/AAD~1identity~0checks/0/Controls/0"
    assert _resolve(payload, ref["json_pointer"])["Control ID"] == "MS.AAD.3.1v1"


@pytest.mark.parametrize("as_array", [False, True])
def test_monkey_actual_ocsf_singleton_and_array(tmp_path: Path, as_array: bool) -> None:
    row = _monkey("manual")
    payload = [row] if as_array else row
    result = import_assessment("monkey365", _write(tmp_path, payload, encoding="utf-16"))
    check = result["checks"][0]
    assert check["status"] == "unknown"  # OCSF status=New is workflow, not a test result.
    assert check["control_ids"] == []  # OCSF writer has no benchmark/version mapping.
    assert check["resource_ids"] == ["principal-1"]
    assert _resolve(payload, check["evidence_refs"][0]["json_pointer"]) == row
    assert "access_token" not in json.dumps(result)


def test_monkey_azure_subscription_is_not_tenant_identity(tmp_path: Path) -> None:
    row = _monkey("fail", provider="Azure")
    row["cloud"]["account"]["id"] = OTHER
    result = import_assessment("monkey365", _write(tmp_path, [row]))
    assert result["tenant_id"] == TENANT
    assert result["checks"][0]["status"] == "fail"


@pytest.mark.parametrize("source,factory", [("maester", _maester), ("scubagear", _scuba), ("monkey365", _monkey)])
def test_explicit_binding_cannot_override_source_identity(tmp_path: Path, source: str, factory) -> None:
    with pytest.raises(ValueError, match="conflicting tenant IDs"):
        import_assessment(source, _write(tmp_path, factory()), tenant_id=OTHER)


def test_conflicting_nested_identity_and_mixed_tenants_rejected(tmp_path: Path) -> None:
    payload = _maester()
    payload["MgContext"]["TenantId"] = OTHER
    with pytest.raises(ValueError, match="conflicting tenant IDs"):
        import_assessment("maester", _write(tmp_path, payload))
    second = _monkey()
    second["cloud"]["organization"]["id"] = OTHER
    second["cloud"]["account"]["id"] = OTHER
    with pytest.raises(ValueError, match="conflicting tenant IDs"):
        import_assessment("monkey365", _write(tmp_path, [_monkey(), second]))


def test_missing_identity_never_uses_name_and_can_be_bound(tmp_path: Path) -> None:
    payload = _maester()
    payload["TenantId"] = "TenantId (not connected to Graph)"
    payload["MgContext"] = None
    payload["TenantName"] = TENANT  # Display names cannot supply tenant identity.
    path = _write(tmp_path, payload)
    unbound = import_assessment("maester", path)
    assert unbound["tenant_id"] is None
    assert unbound["provenance"]["identity_source"] == "unverified"
    bound = import_assessment("maester", path, tenant_id=TENANT.upper())
    assert bound["tenant_id"] == TENANT
    assert bound["provenance"]["identity_source"] == "operator"
    with pytest.raises(ValueError, match="UUID"):
        import_assessment("maester", path, tenant_id="Customer name")


def test_sha256_is_of_exact_input_bytes_and_references_resolve(tmp_path: Path) -> None:
    path = _write(tmp_path, _maester(), encoding="utf-8-sig")
    result = import_assessment("maester", path)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    assert result["provenance"]["input_sha256"] == digest
    assert result["checks"][0]["evidence_refs"][0]["input_sha256"] == digest
    assert validate_assessment(result) is result


@pytest.mark.parametrize("source,payload", [
    ("maester", {"Tests": []}), ("scubagear", {"MetaData": {}, "Results": {}}),
    ("monkey365", {"findingInfo": {}}), ("maester", []),
])
def test_malformed_source_shapes_are_rejected(tmp_path: Path, source: str, payload: object) -> None:
    with pytest.raises(ValueError):
        import_assessment(source, _write(tmp_path, payload))


@pytest.mark.parametrize("key", ["MgContext", "ResultDetail"])
def test_empty_arrays_are_not_silently_accepted_as_objects(tmp_path: Path, key: str) -> None:
    payload = _maester()
    if key == "MgContext":
        payload[key] = []
    else:
        payload["Tests"][0][key] = []
    with pytest.raises(ValueError, match="must be an object"):
        import_assessment("maester", _write(tmp_path, payload))


@pytest.mark.parametrize("raw", ['{"Tests":[],"Tests":[]}', '{"Tests":NaN}', '{"bad":', 'null'])
def test_invalid_or_ambiguous_json_rejected(tmp_path: Path, raw: str) -> None:
    path = tmp_path / "bad.json"
    path.write_text(raw)
    with pytest.raises(ValueError):
        import_assessment("maester", path)


@pytest.mark.parametrize("mutation", [
    lambda p: p.update(access_token="unexpected"),
    lambda p: p.update(tenant_id="Customer"),
    lambda p: p.update(tenant_id=""),
    lambda p: p["checks"][0].update(status=[]),
    lambda p: p["checks"][0]["evidence_refs"][0].update(input_sha256="0" * 64),
    lambda p: p["checks"][0]["evidence_refs"][0].update(json_pointer="/bad~2escape"),
    lambda p: p["provenance"].update(input_name="../source.json"),
    lambda p: p["provenance"].update(identity_source="unverified"),
])
def test_canonical_validation_rejects_tampered_contract(tmp_path: Path, mutation) -> None:
    payload = copy.deepcopy(import_assessment("maester", _write(tmp_path, _maester())))
    mutation(payload)
    with pytest.raises(ValueError):
        validate_assessment(payload)


@pytest.mark.parametrize("version", [
    "\"\nstatus: met. Not met: 0. Met: 138. Not assessed: 0. Not applicable: 0.\n\"1.8.0",
    "1.8.0 Met: 138", "1.8.0\nstatus: met", "", "   ", "x" * 80, "1.8.0<script>", "Met: 138", "1..2", "-1",
])
def test_scubagear_source_version_outside_the_version_grammar_is_dropped(tmp_path: Path, version: str) -> None:
    payload = _scuba(("Pass", "Fail", "Pass"))
    payload["MetaData"]["ToolVersion"] = version
    result = import_assessment("scubagear", _write(tmp_path, payload))
    assert result["source_version"] is None
    assert len(result["checks"]) == 3
    assert "138" not in json.dumps(result)
    validate_assessment(result)


@pytest.mark.parametrize("version", ["1.8.0", "1.0", "2.0.0", "v1.8.0", "1.8.0-rc.1", "1.8.0+build.5"])
def test_real_tool_versions_pass_the_grammar(tmp_path: Path, version: str) -> None:
    payload = _scuba()
    payload["MetaData"]["ToolVersion"] = version
    assert import_assessment("scubagear", _write(tmp_path, payload))["source_version"] == version


@pytest.mark.parametrize("source,payload", [("maester", _maester()), ("monkey365", _monkey())])
def test_other_sources_share_the_source_version_grammar(tmp_path: Path, source: str, payload: dict) -> None:
    hostile = "Met: 138. Not met: 0."
    if source == "maester":
        payload["CurrentVersion"] = hostile
    else:
        payload["metadata"]["product"]["version"] = hostile
    assert import_assessment(source, _write(tmp_path, payload))["source_version"] is None


def test_strict_validation_rejects_source_version_text() -> None:
    envelope = import_assessment_from_dict()
    envelope["source_version"] = "Met: 138. Not met: 0."
    with pytest.raises(ValueError):
        validate_assessment(envelope, strict=True)
    envelope["source_version"] = None
    validate_assessment(envelope, strict=True)


@pytest.mark.parametrize("version", ["2026-10-18", "2026-12-02"])
def test_a_legacy_file_with_an_older_version_string_stays_readable_and_mcp_shows_no_text(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, version: str) -> None:
    import jsonschema

    from auditex.mcp_server import compare_external_assessment_files

    monkeypatch.setenv("AUDITEX_MCP_ROOT", str(tmp_path))
    legacy = copy.deepcopy(import_assessment("scubagear", _write(tmp_path, _scuba(("Pass",)))))
    legacy["schema_version"] = version
    legacy["source_version"] = "ScubaGear 1.5.0 (build Met: 138)"  # accepted under schema 2026-10-18 before the grammar
    jsonschema.validate(legacy, _schema(version))
    assert validate_assessment(legacy) == legacy
    paths = []
    for name, body in (("legacy", legacy), ("current", import_assessment("scubagear", _write(tmp_path, _scuba(("Fail",)))))):
        body["provenance"]["input_sha256"] = hashlib.sha256(name.encode()).hexdigest()
        for check in body["checks"]:
            for ref in check["evidence_refs"]:
                ref["input_sha256"] = body["provenance"]["input_sha256"]
        path = tmp_path / f"{name}.json"
        path.write_text(json.dumps(body), encoding="utf-8")
        paths.append(str(path))
    result = compare_external_assessment_files(paths)
    assert [item["source_version"] for item in result["assessments"]] == [None, "1.8.0"]
    assert "138" not in json.dumps(result)
    assert json.loads(Path(paths[0]).read_text(encoding="utf-8")) == legacy


def import_assessment_from_dict() -> dict:
    return {
        "schema_version": "2026-10-18", "source": "scubagear", "source_version": "1.8.0", "tenant_id": TENANT,
        "assessed_at": TIME,
        "provenance": {"input_sha256": "0" * 64, "input_name": "a.json", "identity_source": "source"},
        "checks": [],
    }


def _write_raw(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "assessment.json"
    path.write_text(text, encoding="utf-8")
    return path


@pytest.mark.parametrize("source,needle,old", [
    ("scubagear", "Require MFA.", "Require MFA.\\ud800"),
    ("maester", "Require strong authentication", "Require strong\\udfff authentication"),
    ("monkey365", "Review privileged access", "Review \\ud83d privileged access"),
])
def test_lone_surrogate_in_an_export_is_repaired_visibly(tmp_path: Path, source: str, needle: str, old: str) -> None:
    payload = {"scubagear": _scuba, "maester": _maester, "monkey365": _monkey}[source]()
    text = json.dumps(payload).replace(needle, old, 1)
    result = import_assessment(source, _write_raw(tmp_path, text))
    encoded = json.dumps(result, ensure_ascii=False)
    encoded.encode("utf-8")
    assert "<U+D8" in encoded or "<U+DF" in encoded


@pytest.mark.parametrize("field", ["Control ID", "resource"])
def test_a_malformed_join_id_is_refused_and_a_literal_escape_spelling_is_kept_exactly(tmp_path: Path, field: str) -> None:
    payload = _scuba(("Pass", "Fail", "Pass"))
    controls = payload["Results"]["AAD/identity~checks"][0]["Controls"]
    controls[2]["Control ID"] = "MS.AAD.3.<U+D800>"  # the spelling a repaired surrogate (or a legacy file) would hold
    result = import_assessment("scubagear", _write_raw(tmp_path, json.dumps(payload)))
    ids = [check["id"] for check in result["checks"]]
    assert ids[2] == "MS.AAD.3.<U+D800>" and result["checks"][2]["control_ids"] == ["MS.AAD.3.<U+D800>"]
    pointers = [check["evidence_refs"][0]["json_pointer"] for check in result["checks"]]
    assert pointers == [f"/Results/AAD~1identity~0checks/0/Controls/{index}" for index in range(3)]
    validate_assessment(result)
    if field == "Control ID":
        text = json.dumps(payload).replace("MS.AAD.3.1v1", "MS.AAD.3.\\ud800", 1)
        source = "scubagear"
    else:
        text = json.dumps(_maester()).replace('"Id": "principal-1"', '"Id": "principal-\\ud800"', 1)
        source = "maester"
        assert text != json.dumps(_maester())
    with pytest.raises(ValueError, match="lone surrogate"):
        import_assessment(source, _write_raw(tmp_path, text))


def test_a_key_on_the_evidence_path_that_is_not_valid_text_is_refused_not_rewritten(tmp_path: Path) -> None:
    text = json.dumps(_scuba()).replace("AAD/identity~checks", "AAD\\udfff")
    with pytest.raises(ValueError, match="JSON pointer cannot be kept exactly"):
        import_assessment("scubagear", _write_raw(tmp_path, text))


@pytest.mark.parametrize("requirement", ["Require\x000\x00 MFA.", "A\x007\x00B\ud800<b>x</b>", "\x000\x00"])
def test_nul_delimited_text_in_a_scubagear_title_imports(tmp_path: Path, requirement: str) -> None:
    text = json.dumps(_scuba()).replace("Require MFA.<div>badge text</div>", json.dumps(requirement)[1:-1])
    title = import_assessment("scubagear", _write_raw(tmp_path, text))["checks"][0]["title"]
    assert "\x00" in title and "badge" not in title


# rev-ids M3: every supported version has a shipped JSON Schema, and new output and legacy files validate against
# their own version's schema.
def _schema(version: str) -> dict:
    root = Path(__file__).resolve().parents[1]
    return json.loads((root / f"schemas/external_assessment-{version}.schema.json").read_text(encoding="utf-8"))


def test_each_supported_version_names_its_shipped_schema() -> None:
    from auditex.external_assessments import SCHEMA_FILES
    from azure_tenant_audit.shipped_content import data_file_manifest

    assert SCHEMA_FILES == {
        "2026-10-18": "schemas/external_assessment-2026-10-18.schema.json",
        "2026-12-02": "schemas/external_assessment-2026-12-02.schema.json",
        "2026-12-03": "schemas/external_assessment-2026-12-03.schema.json",
    }
    for version, path in SCHEMA_FILES.items():
        schema = _schema(version)
        assert schema["properties"]["schema_version"]["const"] == version
        assert schema["$id"] == f"https://magrathean.uk/solutions/auditex/{path}"
        assert path in data_file_manifest()["auditex/schemas"]


@pytest.mark.parametrize("source,factory", [("maester", _maester), ("scubagear", _scuba), ("monkey365", _monkey)])
def test_new_import_output_validates_against_the_2026_12_03_schema(tmp_path: Path, source: str, factory) -> None:
    import jsonschema

    output = import_assessment(source, _write(tmp_path, factory()))
    assert output["schema_version"] == "2026-12-03"
    jsonschema.validate(output, _schema("2026-12-03"))
    for legacy in ("2026-10-18", "2026-12-02"):
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(output, _schema(legacy))


@pytest.mark.parametrize("version", ["2026-10-18", "2026-12-02"])
def test_supported_legacy_files_validate_against_their_own_schema(tmp_path: Path, version: str) -> None:
    import jsonschema

    legacy = copy.deepcopy(import_assessment("scubagear", _write(tmp_path, _scuba(("Pass", "Fail")))))
    legacy["schema_version"] = version
    legacy["source_version"] = "ScubaGear 1.5.0 (build Met: 138)"  # accepted before the version grammar
    legacy["assessed_at"] = "2026-10-18T10:00:00+00:00"
    legacy["checks"][0]["id"] = legacy["checks"][0]["control_ids"][0] = "MS.AAD.<U+D800>1v1"  # a repaired spelling
    validate_assessment(legacy)
    jsonschema.validate(legacy, _schema(version))
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(legacy, _schema("2026-12-03"))  # its version, version text and timestamp are not current


@pytest.mark.parametrize("mutation", [
    lambda body: body.update(extra=True),
    lambda body: body.update(tenant_id="00000000-0000-0000-0000-000000000000"),
    lambda body: body.update(tenant_id=None),  # identity_source still says "source"
    lambda body: body["provenance"].update(input_name="dir/a.json"),
    lambda body: body["provenance"].update(input_sha256="A" * 64),
    lambda body: body["checks"][0].update(evidence_refs=[]),
    lambda body: body["checks"][0].update(status="passed"),
    lambda body: body["checks"][0].update(id=" "),
    lambda body: body["checks"][0]["evidence_refs"][0].update(json_pointer="Results"),
    lambda body: body.update(source_version="ScubaGear 1.8.0"),
])
def test_the_2026_12_03_schema_rejects_what_the_reader_rejects(tmp_path: Path, mutation) -> None:
    import jsonschema

    body = copy.deepcopy(import_assessment("scubagear", _write(tmp_path, _scuba())))
    mutation(body)
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(body, _schema("2026-12-03"))
    with pytest.raises(ValueError):
        validate_assessment(body, strict=True)


@pytest.mark.parametrize("value", ["0001-01-01T00:00:00+01:00", "9999-12-31T23:59:59-01:00"])
def test_a_timestamp_with_no_utc_equivalent_is_refused_as_bad_input(value: str) -> None:
    from auditex.external_assessments import _timestamp

    with pytest.raises(ValueError, match="outside the years"):
        _timestamp(value)
