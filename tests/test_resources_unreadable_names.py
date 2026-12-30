"""M18-T03c: a resource path the file system refuses to look up (a name over NAME_MAX) reads as absent, never raises.

On CPython 3.11 to 3.13 ``Path.exists`` raises ``OSError`` (ENAMETOOLONG) for such a name; the MCP schema manifest tool
crashed on it on Linux.
"""

from __future__ import annotations

LONG = "a" * 300


def test_the_mcp_schema_inventory_of_an_over_long_directory_reports_it_missing() -> None:
    from auditex.mcp_server import contract_schema_inventory

    result = contract_schema_inventory(LONG)

    assert result["schemas"] == [] and result["schema_dir"] == LONG
    assert LONG in result["evidence_missing"]


def test_the_mcp_collector_listing_of_an_over_long_config_path_reports_it_missing() -> None:
    from auditex.mcp_server import list_collectors

    result = list_collectors(config_path=f"{LONG}.json")

    assert result["error"] == "collector definitions file not found"
    assert f"{LONG}.json" in result["evidence_missing"]
