"""MCP text mediums (task mcp-text): every omitted value is named with its size, comparison evidence pointers are
marked as tenant text, and a result of many short top-level fields is paged under the budget."""
from __future__ import annotations

import json

import pytest

from auditex import mcp_text
from auditex.mcp_text import fit_result, shape_result


def _pages(tool: str, result: dict, budget: int) -> list[dict]:
    paged = mcp_text.lay_out(tool, result, budget=budget)
    return [paged.page(number) for number in range(1, 2 + len(paged.later))]


def _paged(pages: list[dict], pointer: str) -> list[tuple[str, object]]:
    """Every key and whole value at ``pointer`` in the order the pages carry them."""
    found = []
    for page in pages[1:]:
        for entry in page["page_items"]:
            if entry["pointer"] == pointer:
                assert "item_split" not in entry and "omitted_bytes" not in entry, entry
                found.append((entry["key"], entry["item"]))
    return found


# ------------------------------------------------------------------- 1. truncation is explicit and lossless in meaning


def test_verdict_block_names_each_field_whose_values_it_cannot_hold() -> None:
    result = {"status": "ok", "summary": {f"metric_{i:03d}": i for i in range(200)}, "rows": ["r" * 200] * 400}
    first = fit_result("auditex_proof_table", result, budget=16_000)
    block = first["result_verdicts"]
    assert [pointer for pointer in block if pointer.startswith("/summary/")] == [
        f"/summary/metric_{i:03d}" for i in range(70)]
    assert block["<omitted>"] == {"/summary": {"pointers": 130, "bytes": 3_350}}
    assert "<pointers omitted>" not in block
    assert first["summary"] == result["summary"]  # the field itself is whole on the page


def test_a_protected_field_squeezed_off_the_page_says_how_many_values_the_block_lacks() -> None:
    result = {"status": "ok", "summary": {f"metric_{i:03d}": i for i in range(200)}, "rows": ["r" * 200] * 400}
    pages = _pages("auditex_proof_table", result, 8_000)
    first = pages[0]
    assert first["summary"] == {"omitted": True, "field": "summary", "bytes": 7_325, "see": "result_verdicts",
                                "values_not_in_result_verdicts": 168, "page": 2, "last_page": 6}
    assert first["result_verdicts"]["<omitted>"] == {"/summary": {"pointers": 168, "bytes": 4_300}}
    assert all(mcp_text.emitted_size(page) <= 8_000 for page in pages)
    assert _paged(pages, "/summary") == list(result["summary"].items())


def test_an_omitted_verdict_block_is_never_pointed_to() -> None:
    result = {"status": "ok", "counts": {f"metric_{i:03d}": i for i in range(200)}, "rows": ["r" * 200] * 400}
    first = fit_result("auditex_proof_table", result, budget=8_000)
    assert first["result_verdicts"] == {"omitted": True, "field": "result_verdicts", "bytes": first["result_verdicts"]["bytes"]}
    assert first["counts"] == {"omitted": True, "field": "counts", "bytes": 7_325, "page": 2, "last_page": 5}
    assert mcp_text.emitted_size(first) <= 8_000
    assert _paged(_pages("auditex_proof_table", result, 8_000), "/counts") == list(result["counts"].items())


def test_verdict_block_marks_a_clipped_verdict_string() -> None:
    reason = "R" * 300
    result = {"status": "ok", "summary": {"reason_text": reason}, "rows": ["r" * 200] * 400}
    block = fit_result("auditex_proof_table", result)["result_verdicts"]
    assert block["/summary/reason_text"] == "R" * 80 + "…<220 chars omitted>"


def test_a_squeezed_protected_field_names_itself_and_its_size() -> None:
    context = {f"pair_{i:03d}": {"left": "L" * 60, "right": "R" * 60, "outcome": "agreement"} for i in range(60)}
    result = {"status": "ok", "compare_context": context, "rows": ["r" * 200] * 40}
    first = fit_result("auditex_proof_table", result, budget=4_000)
    marker = first["compare_context"]
    assert marker["omitted"] is True and marker["field"] == "compare_context" and marker["see"] == "result_verdicts"
    assert marker["bytes"] == mcp_text.emitted_size(json.loads(json.dumps(context)))
    assert marker["values_not_in_result_verdicts"] == first["result_verdicts"]["<omitted>"]["/compare_context"]["pointers"]
    assert mcp_text.emitted_size(first) <= 4_000


def test_a_never_dropped_field_cut_to_its_core_says_so() -> None:
    sweep = {"window_days": 30, "counts": {"found": 16},
             "signals": [{"id": f"m365.signal_{i:02d}", "title": "T" * 120, "status": "found", "finding_count": 25,
                          "finding_ids": [f"mailbox_forwarding:a-{j}:r-{i}" for j in range(25)]} for i in range(16)]}
    source = shape_result("auditex_summarize_run", {"status": "ok", "breach_sweep": sweep})
    first = fit_result("auditex_summarize_run", source, budget=6_000)
    assert mcp_text.emitted_size(first) <= 6_000
    assert first["breach_sweep"]["<core only>"] == {"field": "breach_sweep", "bytes": mcp_text.emitted_size(source["breach_sweep"]),
                                                    "page": 2, "last_page": first["result_truncated"]["pages"]}
    assert {"pointer": "/breach_sweep", "returned": 0, "total": 3, "cut_unit": "keys"} in first["result_truncated"]["cuts"]
    assert [row["id"] for row in first["breach_sweep"]["signals"]] == [row["id"] for row in sweep["signals"]]


def test_text_behind_a_pointer_longer_than_a_page_names_its_offset_and_the_chars_it_omits() -> None:
    key = "/" * 500  # 1,000 characters once escaped in a pointer
    result = {"status": "ok", "changes": {key: "x" * 5_000}}
    pages = _pages("auditex_diff_runs", result, 2_500)
    assert all(mcp_text.emitted_size(page) <= 2_500 for page in pages)
    entries = [entry for page in pages[1:] for entry in page["page_items"]]
    received = sum(len(entry["text"]) for entry in entries if "text" in entry)
    unfit = [entry for entry in entries if "omitted_bytes" in entry]
    assert len(unfit) == 1
    entry = unfit[0]
    assert entry["offset"] == received and entry["omitted_chars"] == 5_000 - received
    assert received + entry["omitted_chars"] == 5_000
    assert entry["pointer_chars"] == 1_009
    assert entry["pointer_sha256"] == mcp_text._digest("/changes/" + "~1" * 500)


def test_an_unfit_key_names_its_length() -> None:
    key = "k" * 2_000
    result = {"status": "ok", "changes": {key: {key: ["x" * 50] * 4}}}
    pages = _pages("auditex_diff_runs", result, 2_500)
    unfit = [entry for page in pages[1:] for entry in page["page_items"] if "omitted_bytes" in entry]
    assert unfit and all(entry["key_chars"] == 2_000 for entry in unfit if "key" in entry)
    assert any("key" in entry for entry in unfit)


# ------------------------------------------------------------------------- 2. comparison evidence pointers are marked


def _check(pointer: str) -> dict:
    return {"id": "MS.AAD.3.1v1", "title": "t", "status": "pass", "control_ids": ["MS.AAD.3.1v1"],
            "evidence_refs": [{"source": "scubagear", "input_sha256": "0" * 64, "json_pointer": pointer}]}


def test_comparison_evidence_pointers_are_marked_as_tenant_text() -> None:
    pointer = "/Results/AAD/0/Controls/" + "/".join(f"seg{i}" for i in range(250))  # ID-shaped, over 1,024 chars
    tool = "auditex_compare_external_assessments"
    result = {"status": "ok", "controls": [{"control_id": "MS.AAD.3.1v1", "assessments": [{"checks": [_check(pointer)]}]}],
              "coverage_gaps": [{"control_id": "MS.AAD.3.1v1", "check": _check(pointer),
                                 "assessments": [{"checks": [_check(pointer)]}]}]}
    shown = shape_result(tool, result)
    patterns = shown["tenant_text_paths"]
    for where in ("/controls/0/assessments/0/checks/0/evidence_refs/0/json_pointer",
                  "/coverage_gaps/0/check/evidence_refs/0/json_pointer",
                  "/coverage_gaps/0/assessments/0/checks/0/evidence_refs/0/json_pointer"):
        assert any(mcp_text.pointer_matches(where, pattern) for pattern in patterns), where
    assert "/controls/*/assessments/*/checks/*/evidence_refs/*/json_pointer" in patterns
    # a pointer is data a client resolves: marked, never clipped
    assert shown["coverage_gaps"][0]["check"]["evidence_refs"][0]["json_pointer"] == pointer
    normalized = shape_result("auditex_normalize_external_assessment", {"checks": [_check(pointer)]})
    assert "/checks/*/evidence_refs/*/json_pointer" in normalized["tenant_text_paths"]
    assert normalized["checks"][0]["evidence_refs"][0]["json_pointer"] == pointer


# ------------------------------------------------------------------ 3. many short top-level fields stay under budget


def test_three_hundred_short_fields_are_paged_under_the_budget_with_a_more_available_marker() -> None:
    result = {"status": "ok", "open_count": 7, **{f"field_{i:03d}": "v" * 90 for i in range(300)}}
    pages = _pages("auditex_list_profiles", result, mcp_text.RESULT_BUDGET_BYTES)
    assert len(pages) == 2
    assert all(mcp_text.emitted_size(page) <= mcp_text.RESULT_BUDGET_BYTES for page in pages)
    first = pages[0]
    assert first["status"] == "ok"
    assert first["result_truncated"]["more_available"] is True
    assert "more_available" not in pages[-1]["result_truncated"]
    assert [cut["pointer"] for cut in first["result_truncated"]["cuts"]] == ["/result_more_fields"]
    assert first["result_verdicts"]["/result_more_fields/open_count"] == 7
    rebuilt = dict(first["result_more_fields"])
    for entry in pages[1]["page_items"]:
        assert entry["pointer"] == "/result_more_fields"
        rebuilt[entry["key"]] = entry["item"]
    assert rebuilt == {key: value for key, value in result.items() if key != "status"}
    assert list(rebuilt) == [key for key in result if key != "status"]


def test_a_few_short_fields_stay_at_the_top_level() -> None:
    result = {"status": "ok", "run_id": "r1", "rows": ["r" * 200] * 400}
    first = fit_result("auditex_proof_table", result)
    assert first["run_id"] == "r1" and "result_more_fields" not in first


# ------------------------------------------------------------------- 4. review rev-w3: nothing kept whole is discarded


def test_review_a_protected_field_too_large_for_a_page_is_paged_with_every_value(monkeypatch: pytest.MonkeyPatch) -> None:
    """Review rev-w3 (high), literal: summary was replaced on page 1, result_verdicts held 207 of its 3,000 values,
    and no later page held the other 2,793."""
    result = {"status": "ok", "summary": {f"metric_{i}": i for i in range(3000)}, "rows": ["x" * 200] * 100}
    direct = fit_result("auditex_proof_table", result, page=5)
    lay_out = mcp_text.lay_out
    calls = []

    def counted(*args, **kwargs):
        calls.append(1)
        return lay_out(*args, **kwargs)

    monkeypatch.setattr(mcp_text, "lay_out", counted)
    pages = _pages("auditex_proof_table", result, mcp_text.RESULT_BUDGET_BYTES)
    assert calls == [1] and pages[4] == direct
    assert all(mcp_text.emitted_size(page) <= mcp_text.RESULT_BUDGET_BYTES for page in pages)
    first = pages[0]
    assert first["summary"] == {"omitted": True, "field": "summary", "bytes": 115_905, "see": "result_verdicts",
                                "values_not_in_result_verdicts": 2_777, "page": 2, "last_page": 12}
    assert first["result_truncated"]["cuts"][0] == {"pointer": "/summary", "returned": 0, "total": 3000, "cut_unit": "keys"}
    assert len(pages) == 12
    assert _paged(pages, "/summary") == list(result["summary"].items())
    rows = first["rows"] + [entry["item"] for page in pages[1:] for entry in page["page_items"] if entry["pointer"] == "/rows"]
    assert rows == result["rows"]


def _long_keys(pages: list[dict]) -> list[dict]:
    """``result_long_keys`` rebuilt from pages 2 onwards: each item's ``key`` text and ``value``, nothing omitted."""
    items: dict[int, dict] = {}
    for page in pages[1:]:
        for entry in page["page_items"]:
            assert "omitted_bytes" not in entry and "omitted_chars" not in entry, entry
            pointer = entry["pointer"]
            if pointer == "/result_long_keys":
                items.setdefault(entry["index"], {})
            elif pointer.startswith("/result_long_keys/") and pointer.endswith("/key"):
                item = items[int(pointer.split("/")[2])]
                item["key"] = item.get("key", "") + entry["text"]
            elif pointer.startswith("/result_long_keys/") and "item" in entry:
                items[int(pointer.split("/")[2])][entry["key"]] = entry["item"]
    return [items[index] for index in sorted(items)]


def test_review_a_single_oversized_top_level_key_stays_within_the_budget() -> None:
    """Review rev-w3 (medium), literal: one 50,000-character key gave 100,482 emitted bytes against 48,000."""
    key = "x" * 50000
    pages = _pages("auditex_list_profiles", {"status": "ok", key: 1}, mcp_text.RESULT_BUDGET_BYTES)
    assert all(mcp_text.emitted_size(page) <= mcp_text.RESULT_BUDGET_BYTES for page in pages)
    assert pages[0]["result_long_keys"] == {"omitted": 1, "cut_unit": "items", "page": 2, "last_page": 5}
    assert _long_keys(pages) == [{"key": key, "value": 1}]


def test_check_a_string_behind_an_oversized_key_is_paged_not_omitted() -> None:
    """Fix check chk-text (high), literal: the string behind a 50,000-character key was omitted on page 2
    (``omitted_chars`` 12) and unreachable."""
    key = "x" * 50000
    pages = _pages("auditex_list_profiles", {"status": "ok", key: "secret-value"}, mcp_text.RESULT_BUDGET_BYTES)
    assert len(pages) == 5
    assert all(mcp_text.emitted_size(page) <= mcp_text.RESULT_BUDGET_BYTES for page in pages)
    assert _long_keys(pages) == [{"key": key, "value": "secret-value"}]


def test_check_a_caller_key_with_the_folded_name_never_blocks_folding() -> None:
    """Fix check chk-text (high), literal: a result_more_fields key of the caller's own bypassed folding, so the value
    behind a 50,000-character key was omitted on a single page with nothing to retrieve it."""
    key = "x" * 50000
    result = {"status": "ok", "result_more_fields": {}, key: 1}
    pages = _pages("auditex_list_profiles", result, mcp_text.RESULT_BUDGET_BYTES)
    assert len(pages) == 5
    assert all(mcp_text.emitted_size(page) <= mcp_text.RESULT_BUDGET_BYTES for page in pages)
    assert "fields_omitted" not in pages[0]["result_truncated"]
    assert pages[0]["result_more_fields"] == {"result_more_fields": {}}
    assert _long_keys(pages) == [{"key": key, "value": 1}]


def test_an_oversized_top_level_key_over_a_container_is_paged_within_the_budget() -> None:
    key = "k" * 30000
    result = {"status": "ok", key: ["v" * 100] * 30, "rows": ["r" * 200] * 300}
    pages = _pages("auditex_list_profiles", result, 20_000)
    assert all(mcp_text.emitted_size(page) <= 20_000 for page in pages)
    assert key not in pages[0] and "result_long_keys" in pages[0]
    assert _long_keys(pages) == [{"key": key, "value": ["v" * 100] * 30}]


def test_a_page_the_fallbacks_cannot_hold_names_each_field_it_leaves_out() -> None:
    doc = {"status": "ok", "result_truncated": {"page": 1, "pages": 1, "budget_bytes": 1_500}, "blob": "b" * 5_000,
           "y" * 100: "z" * 5_000}
    capped = mcp_text._capped(doc, 1_500)
    assert mcp_text.emitted_size(capped) <= 1_500
    assert capped["status"] == "ok"
    assert capped["result_truncated"]["fields_omitted"] == [
        {"field": "blob", "field_chars": 4, "bytes": mcp_text.emitted_size("b" * 5_000)},
        {"field": "y" * 64, "field_chars": 100, "bytes": mcp_text.emitted_size("z" * 5_000),
         "field_sha256": mcp_text._digest("y" * 100)}]
