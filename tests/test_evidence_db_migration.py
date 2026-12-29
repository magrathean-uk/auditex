"""C2: evidence DB schema migration / forward-compat.

``build_run_evidence_index`` replaces ``index/evidence.sqlite`` with a
fresh index of the three canonical tables (run_meta, section_stats,
normalized_records). The
canonical contract is therefore:

1. A bundle from a prior auditex release (with a different / older
   schema in evidence.sqlite) must NOT crash the rebuild.
2. After rebuild, the DB must have exactly the current schema with
   columns matching ``_SCHEMA`` in ``src/azure_tenant_audit/evidence_db.py``.
3. All normalized records from the bundle's ``normalized/*.json`` files
   must be re-indexed; nothing leaks from the prior schema.

The test below plants a deliberately-foreign DB at the target path
(extra table, different columns, foreign indexes) and asserts the
rebuild emits the canonical schema with the expected data populated.
"""
from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from pathlib import Path
from weakref import ref

import pytest

from azure_tenant_audit.evidence_db import build_run_evidence_index

# Tables the rebuild must produce, paired with the columns those tables
# must have (column NAME only — types/constraints are exercised by the
# normal contract-smoke run already).
_EXPECTED_TABLES: dict[str, set[str]] = {
    "run_meta": {"key", "value"},
    "section_stats": {"section_name", "item_count", "source_path"},
    "normalized_records": {
        "run_id",
        "tenant_name",
        "section_name",
        "record_index",
        "record_key",
        "display_name",
        "source_name",
        "collector",
        "severity",
        "record_json",
        "source_path",
    },
}

_SECTION_DOCUMENTS = (
    ("empty", '{"kind":"empty","records":[]}'),
    ("groups", '{"kind":"groups","records":[{"id":"g1","display_name":"First group"}]}'),
    ("users", '{"kind":"users","records":[{"key":"user:u2","id":"u2","active":true},'
              '{"key":"user:u1","id":"u1","active":false,"labels":["synthetic"]}]}'),
)
_RUN_DOC = '{"run_id":"migration","tenant_name":"example","created_utc":"2026-11-12T09:00:00Z"}'
_SUMMARY_DOC = '{"run_id":"migration","tenant_name":"example","overall_status":"ok"}'


@pytest.fixture
def small_bundle(tmp_path: Path) -> Path:
    run_dir = tmp_path / "example-migration"
    normalized = run_dir / "normalized"
    run_dir.mkdir(mode=0o700)
    normalized.mkdir(mode=0o700)
    (run_dir / "run-manifest.json").write_text(_RUN_DOC, encoding="utf-8")
    (run_dir / "summary.json").write_text(_SUMMARY_DOC, encoding="utf-8")
    for section, document in _SECTION_DOCUMENTS:
        (normalized / f"{section}.json").write_text(document, encoding="utf-8")
    return run_dir


def _assert_normalized_records(conn: sqlite3.Connection) -> None:
    assert conn.execute("SELECT section_name, item_count, source_path FROM section_stats ORDER BY section_name").fetchall() == [
        ("empty", 0, "normalized/empty.json"),
        ("groups", 1, "normalized/groups.json"),
        ("users", 2, "normalized/users.json"),
    ]
    stored = conn.execute(
        "SELECT section_name, record_index, record_key, record_json FROM normalized_records ORDER BY section_name, record_index"
    ).fetchall()
    assert [(section, index, key, json.loads(row)) for section, index, key, row in stored] == [
        ("groups", 0, "groups:g1", {"id": "g1", "display_name": "First group"}),
        ("users", 0, "user:u2", {"key": "user:u2", "id": "u2", "active": True}),
        ("users", 1, "user:u1", {"key": "user:u1", "id": "u1", "active": False, "labels": ["synthetic"]}),
    ]
    assert conn.execute("SELECT DISTINCT run_id, tenant_name FROM normalized_records").fetchall() == [("migration", "example")]
    meta = dict(conn.execute("SELECT key, value FROM run_meta"))
    assert json.loads(meta.pop("summary")) == json.loads(_SUMMARY_DOC)
    assert meta == {**json.loads(_RUN_DOC), "run_dir": "example-migration"}


def _table_columns(conn: sqlite3.Connection, table: str) -> set[str]:
    return {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}


def _all_tables(conn: sqlite3.Connection) -> set[str]:
    return {
        row[0]
        for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        )
        if not row[0].startswith("sqlite_")
    }


def _plant_legacy_db(target: Path) -> None:
    """Write a DB at the canonical evidence.sqlite path that uses a
    foreign schema — emulates an older auditex release or third-party
    inspection tool that touched the file."""
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        target.unlink()
    with sqlite3.connect(target) as conn:
        conn.executescript(
            """
            CREATE TABLE legacy_run_meta (run_id TEXT, info TEXT);
            CREATE TABLE legacy_findings (
                rule_id TEXT,
                severity TEXT,
                old_column_only_in_legacy TEXT
            );
            CREATE INDEX idx_legacy_findings_rule ON legacy_findings(rule_id);
            INSERT INTO legacy_run_meta VALUES ('old-run-id', 'should-be-wiped');
            INSERT INTO legacy_findings VALUES ('old.rule', 'high', 'leaked');
            """
        )
        conn.commit()


def test_legacy_evidence_db_is_replaced_with_canonical_schema(small_bundle: Path) -> None:
    """Plant a foreign-schema DB; rebuild; assert exactly the canonical
    tables emerge with the right columns and the legacy artefacts are
    gone."""
    legacy_db = small_bundle / "index" / "evidence.sqlite"
    _plant_legacy_db(legacy_db)

    rebuilt_path = build_run_evidence_index(small_bundle)
    assert rebuilt_path == legacy_db

    with sqlite3.connect(rebuilt_path) as conn:
        tables = _all_tables(conn)
        assert tables == set(_EXPECTED_TABLES), (
            f"rebuilt DB tables drifted from canonical contract: got {sorted(tables)}, "
            f"expected {sorted(_EXPECTED_TABLES)}"
        )
        for table, expected_columns in _EXPECTED_TABLES.items():
            actual = _table_columns(conn, table)
            missing = expected_columns - actual
            extra = actual - expected_columns
            assert not missing, f"{table}: missing columns {missing}"
            assert not extra, f"{table}: unexpected extra columns {extra}"
        # Legacy rows must not survive the rebuild.
        for legacy_value in conn.execute("SELECT key, value FROM run_meta"):
            assert legacy_value[1] != "should-be-wiped"


def test_rebuild_populates_normalized_records_after_legacy_overwrite(
    small_bundle: Path,
) -> None:
    """The rebuild must source data from the bundle's normalized/*.json
    files, not from the previous DB. Plant a legacy DB, rebuild, and
    confirm the normalized records appear."""
    legacy_db = small_bundle / "index" / "evidence.sqlite"
    _plant_legacy_db(legacy_db)

    build_run_evidence_index(small_bundle)

    with sqlite3.connect(legacy_db) as conn:
        _assert_normalized_records(conn)


def test_rebuild_is_safe_when_target_db_does_not_exist(small_bundle: Path) -> None:
    """Cold path: no legacy DB, no prior finalize — rebuild must still
    produce a valid canonical DB so an external script can run
    build_run_evidence_index against an existing bundle without
    re-finalising."""
    db_path = small_bundle / "index" / "evidence.sqlite"
    assert not db_path.exists()
    assert build_run_evidence_index(small_bundle) == db_path

    with sqlite3.connect(db_path) as conn:
        assert _all_tables(conn) == set(_EXPECTED_TABLES)
        _assert_normalized_records(conn)


def test_rebuild_drops_foreign_indexes(small_bundle: Path) -> None:
    """Foreign indexes from the legacy DB must not survive the rebuild
    — an external SQLite tool inspecting the rebuilt file should see
    only the indexes defined in ``_INDEXES``."""
    legacy_db = small_bundle / "index" / "evidence.sqlite"
    _plant_legacy_db(legacy_db)

    build_run_evidence_index(small_bundle)

    with sqlite3.connect(legacy_db) as conn:
        index_names = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='index'"
            )
            if not row[0].startswith("sqlite_")
        }
    # The rebuild creates exactly the three canonical indexes; the
    # legacy ``idx_legacy_findings_rule`` was wiped along with its
    # underlying table.
    expected = {
        "idx_normalized_records_key",
        "idx_normalized_records_collector",
        "idx_normalized_records_section",
    }
    assert index_names == expected, (
        f"index drift: got {sorted(index_names)}, expected {sorted(expected)}"
    )


def test_index_drops_the_previous_section_before_loading_the_next(small_bundle, monkeypatch):
    from azure_tenant_audit import evidence_db

    class TrackedList(list):
        pass

    read_json = evidence_db._read_json
    previous = None

    def track_sections(path, fallback):
        nonlocal previous
        if path.name == "users.json":
            assert previous is not None and previous() is None
        payload = read_json(path, fallback)
        if path.name == "groups.json":
            item = payload["records"][0]
            item["labels"] = TrackedList(["synthetic"])
            previous = ref(item["labels"])
            payload["records"] += [None, {"id": "g2"}, "malformed", {"id": "g3"}]
        return payload

    monkeypatch.setattr(evidence_db, "_read_json", track_sections)
    index = build_run_evidence_index(small_bundle)
    with closing(sqlite3.connect(index)) as conn:
        rows = conn.execute("SELECT section_name, record_index, record_key FROM normalized_records "
                            "ORDER BY section_name, record_index").fetchall()
    assert rows == [("groups", 0, "groups:g1"), ("groups", 1, "groups:g2"), ("groups", 2, "groups:g3"),
                    ("users", 0, "user:u2"), ("users", 1, "user:u1")]
