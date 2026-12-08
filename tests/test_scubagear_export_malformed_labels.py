"""M18-T03d: a ScubaGear result label that is not a string is not assessed, never a crash (scubagear_export.py:941).

The assessment_import fuzz target fed a ScubaResults export whose control Result was an object or a list; mapping it
to a not-assessed reason looked it up in a dict and raised TypeError (unhashable).
"""

from __future__ import annotations

from auditex.scubagear_export import build_baseline


def test_result_labels_that_are_not_text_read_as_not_assessed_other() -> None:
    rows = {"AAD": [{"Controls": [
        {"Control ID": "MS.AAD.1.1v1", "Result": {"Pass": True}},
        {"Control ID": "MS.AAD.2.1v1", "Result": ["Pass"]},
        {"Control ID": "MS.AAD.3.1v1", "Result": "Pass"},
        {"Control ID": "MS.AAD.4.1v1", "Result": "N/A"},
    ]}]}
    raw = {"aad_successful_commands": [], "aad_unsuccessful_commands": []}

    baseline, reasons, unmappable = build_baseline(rows, raw, kind="scubaresults")

    assert baseline["MS.AAD.1.1v1"] == baseline["MS.AAD.2.1v1"] == "not_assessed"
    assert reasons["MS.AAD.1.1v1"] == reasons["MS.AAD.2.1v1"] == "other"
    assert baseline["MS.AAD.3.1v1"] == "pass"
    assert (baseline["MS.AAD.4.1v1"], reasons["MS.AAD.4.1v1"]) == ("not_assessed", "manual")
    assert unmappable == []
