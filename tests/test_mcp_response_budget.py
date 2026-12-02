from auditex.mcp_text import fit_result
from auditex.reporting import proof_table
from auditex.run_bundle import RunBundle


def test_proof_counts_distinguish_rule_and_run_totals_on_each_page(tmp_path, monkeypatch):
    rows = [
        {"finding_id": "a", "rule_id": "collector.issue.permission", "severity": "high", "proof_status": "supported"},
        {"finding_id": "b", "rule_id": "collector.issue.service", "severity": "low", "proof_status": "supported"},
        {"finding_id": "c", "rule_id": "collector.issue.service", "severity": "medium", "proof_status": "supported"},
    ]
    monkeypatch.setattr(RunBundle, "proof_table_rows", lambda self: rows)
    monkeypatch.setattr(RunBundle, "finding_rows", lambda self: [])
    payload = proof_table(tmp_path)
    assert payload["counts"]["proof_rows"] == 3
    assert payload["counts"]["proof_rows_scope"] == "all_rules"
    assert payload["proof_rows_by_rule"] == [
        {"rule_id": "collector.issue.permission", "rows": 1, "max_severity": "high"},
        {"rule_id": "collector.issue.service", "rows": 2, "max_severity": "medium"},
    ]
    payload["extra"] = ["x" * 300] * 40
    first = fit_result("auditex_proof_table", payload, budget=3000)
    assert first["result_truncated"]["pages"] > 1
    second = fit_result("auditex_proof_table", payload, page=2, budget=3000)
    assert first["counts"]["proof_rows"] == second["counts"]["proof_rows"] == 3
    assert first["counts"]["proof_rows_scope"] == second["counts"]["proof_rows_scope"] == "all_rules"


def test_served_proof_preserves_scoped_counts(tmp_path, monkeypatch):
    from auditex.mcp_server import proof_table as mcp_proof_table

    monkeypatch.setenv("AUDITEX_MCP_ROOT", str(tmp_path))
    rows = [{"finding_id": "a", "rule_id": "collector.issue.permission", "severity": "high", "proof_status": "supported"}]
    monkeypatch.setattr(RunBundle, "proof_table_rows", lambda self: rows)
    monkeypatch.setattr(RunBundle, "finding_rows", lambda self: [])
    result = mcp_proof_table(run_dir=str(tmp_path))
    assert result["counts"]["proof_rows_scope"] == "all_rules"
    assert result["proof_rows_by_rule"] == [{"rule_id": "collector.issue.permission", "rows": 1, "max_severity": "high"}]


def test_proof_uses_exact_finding_id_and_does_not_count_status_as_product_counter(tmp_path, monkeypatch):
    rows = [
        {"finding_id": " f ", "rule_id": "collector.issue.permission", "severity": "critical", "proof_status": "proof_rows"},
        {"finding_id": "f", "proof_status": "supported"},
    ]
    findings = [
        {"id": "f", "rule_id": "collector.issue.permission", "severity": "high"},
        {"id": " f ", "rule_id": "collector.issue.service", "severity": "low"},
    ]
    monkeypatch.setattr(RunBundle, "proof_table_rows", lambda self: rows)
    monkeypatch.setattr(RunBundle, "finding_rows", lambda self: findings)
    result = proof_table(tmp_path)
    assert result["counts"]["proof_rows"] == 2
    assert result["counts"]["supported"] == 1
    assert result["proof_rows_by_rule"] == [
        {"rule_id": "collector.issue.permission", "rows": 1, "max_severity": "high"},
        {"rule_id": "collector.issue.service", "rows": 1, "max_severity": "low"},
    ]


def test_cut_positive_list_keeps_omission_marker():
    result = {"counts": {"positive": 8}, "signals": [{"name": "x" * 900} for _ in range(8)]}
    first = fit_result("auditex_summarize_run", result, budget=1500)
    assert first["counts"] == {"positive": 8}
    assert first["signals"] != []
    assert first["result_truncated"]["pages"] > 1
