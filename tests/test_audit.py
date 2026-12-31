"""Tests for the append-only SQLite audit log."""

from __future__ import annotations

import asyncio
import concurrent.futures
import sqlite3
from pathlib import Path

import pytest

from agent_gate.audit import (
    SCHEMA_VERSION,
    AuditEntry,
    AuditInitError,
    AuditLogger,
    AuditWriteError,
)
from agent_gate.policy.schema import DecisionAction

POLICY_HASH = "a" * 64


def _make_entry(
    entry_id: str,
    *,
    action: DecisionAction = "allow",
    rule_id: str | None = "allow-read-sandbox",
    reason_code: str = "MATCHED_ALLOW",
) -> AuditEntry:
    return AuditEntry(
        id=entry_id,
        timestamp_utc="2026-12-31T12:00:00Z",
        agent_id="demo-agent",
        tool="read_file",
        action=action,
        rule_id=rule_id,
        reason_code=reason_code,
        policy_hash=POLICY_HASH,
    )


def test_audit_init_rejects_invalid_busy_timeout(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="busy_timeout_ms"):
        AuditLogger(tmp_path / "audit.db", busy_timeout_ms=0)
    with pytest.raises(ValueError, match="busy_timeout_ms"):
        AuditLogger(tmp_path / "audit.db", busy_timeout_ms=True)


def test_fetch_recent_rejects_invalid_limit(tmp_path: Path) -> None:
    audit = AuditLogger(tmp_path / "audit.db")
    audit.initialize()
    with pytest.raises(ValueError, match="limit"):
        audit.fetch_recent(limit=0)
    with pytest.raises(ValueError, match="limit"):
        audit.fetch_recent(limit=False)


def test_initialize_creates_schema_wal_and_triggers(tmp_path: Path) -> None:
    db_path = tmp_path / "nested" / "audit.db"
    audit = AuditLogger(db_path)

    audit.initialize()

    assert audit.db_path == db_path
    conn = sqlite3.connect(str(db_path))
    try:
        journal_mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        user_version = conn.execute("PRAGMA user_version").fetchone()[0]
        triggers = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'trigger'"
            ).fetchall()
        }
    finally:
        conn.close()

    assert str(journal_mode).lower() == "wal"
    assert int(user_version) == SCHEMA_VERSION
    assert triggers == {"prevent_audit_update", "prevent_audit_delete"}


def test_every_connection_enables_recursive_triggers(tmp_path: Path) -> None:
    db_path = tmp_path / "audit.db"
    audit = AuditLogger(db_path)
    audit.initialize()

    conn = audit._connect()
    try:
        recursive = conn.execute("PRAGMA recursive_triggers").fetchone()[0]
        foreign_keys = conn.execute("PRAGMA foreign_keys").fetchone()[0]
        synchronous = conn.execute("PRAGMA synchronous").fetchone()[0]
        busy_timeout = conn.execute("PRAGMA busy_timeout").fetchone()[0]
    finally:
        conn.close()

    assert recursive == 1
    assert foreign_keys == 1
    assert synchronous == 2  # FULL
    assert busy_timeout == 5000


def test_record_and_fetch_recent_roundtrip_and_restart(tmp_path: Path) -> None:
    db_path = tmp_path / "audit.db"
    first = AuditLogger(db_path)
    first.initialize()
    entry1 = _make_entry("id-1", action="allow", rule_id="r1")
    entry2 = _make_entry("id-2", action="deny", rule_id=None, reason_code="NO_MATCH")

    first.record(entry1)
    first.record(entry2)

    restarted = AuditLogger(db_path)
    restarted.initialize()
    rows = restarted.fetch_recent(limit=10)

    assert rows == [entry2, entry1]


def test_append_only_blocks_update_delete_and_insert_or_replace(tmp_path: Path) -> None:
    db_path = tmp_path / "audit.db"
    audit = AuditLogger(db_path)
    audit.initialize()
    original = _make_entry("id-immutable", action="deny", rule_id="r-deny")
    audit.record(original)

    conn = audit._connect()
    try:
        with pytest.raises(sqlite3.IntegrityError, match="UPDATE is forbidden"):
            conn.execute(
                "UPDATE audit_log SET action = 'allow' WHERE id = ?",
                (original.id,),
            )

        with pytest.raises(sqlite3.IntegrityError, match="DELETE is forbidden"):
            conn.execute("DELETE FROM audit_log WHERE id = ?", (original.id,))

        with pytest.raises(sqlite3.IntegrityError, match="DELETE is forbidden"):
            conn.execute(
                "INSERT OR REPLACE INTO audit_log "
                "(id, timestamp_utc, agent_id, tool, action, rule_id, reason_code, policy_hash) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    original.id,
                    "2026-12-31T13:00:00Z",
                    "attacker",
                    "read_file",
                    "allow",
                    "fake",
                    "MATCHED_ALLOW",
                    POLICY_HASH,
                ),
            )
    finally:
        conn.close()

    assert audit.fetch_recent(limit=5) == [original]


def test_initialize_refuses_wrong_schema_version(tmp_path: Path) -> None:
    db_path = tmp_path / "audit.db"
    audit = AuditLogger(db_path)
    audit.initialize()

    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("PRAGMA user_version = 99")
        conn.commit()
    finally:
        conn.close()

    with pytest.raises(AuditInitError, match="schema version mismatch"):
        AuditLogger(db_path).initialize()


def test_initialize_refuses_missing_table_with_nonzero_version(tmp_path: Path) -> None:
    db_path = tmp_path / "audit.db"
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        conn.commit()
    finally:
        conn.close()

    with pytest.raises(AuditInitError, match="missing required audit_log table"):
        AuditLogger(db_path).initialize()


def test_initialize_refuses_altered_check_constraint(tmp_path: Path) -> None:
    db_path = tmp_path / "audit.db"
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            """
            CREATE TABLE audit_log (
                id TEXT PRIMARY KEY NOT NULL,
                timestamp_utc TEXT NOT NULL,
                agent_id TEXT NOT NULL,
                tool TEXT NOT NULL,
                action TEXT NOT NULL,
                rule_id TEXT,
                reason_code TEXT NOT NULL,
                policy_hash TEXT NOT NULL
            )
            """
        )
        conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        conn.commit()
    finally:
        conn.close()

    with pytest.raises(AuditInitError, match="constraint does not match"):
        AuditLogger(db_path).initialize()


def test_initialize_refuses_altered_columns(tmp_path: Path) -> None:
    db_path = tmp_path / "audit.db"
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            """
            CREATE TABLE audit_log (
                id TEXT PRIMARY KEY NOT NULL,
                timestamp_utc TEXT NOT NULL,
                agent_id TEXT NOT NULL,
                tool TEXT NOT NULL,
                action TEXT NOT NULL CHECK (action IN ('allow', 'deny', 'needs_approval')),
                rule_id TEXT,
                reason_code TEXT NOT NULL,
                policy_hash TEXT NOT NULL,
                extra_col TEXT
            )
            """
        )
        conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        conn.commit()
    finally:
        conn.close()

    with pytest.raises(AuditInitError, match="columns do not match"):
        AuditLogger(db_path).initialize()


def test_initialize_refuses_dropped_trigger_and_does_not_recreate(tmp_path: Path) -> None:
    db_path = tmp_path / "audit.db"
    audit = AuditLogger(db_path)
    audit.initialize()

    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("DROP TRIGGER prevent_audit_delete")
        conn.commit()
    finally:
        conn.close()

    with pytest.raises(AuditInitError, match="append-only triggers do not match"):
        AuditLogger(db_path).initialize()

    conn = sqlite3.connect(str(db_path))
    try:
        triggers = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'trigger'"
            ).fetchall()
        }
    finally:
        conn.close()

    assert triggers == {"prevent_audit_update"}


def test_initialize_refuses_tampered_trigger_sql(tmp_path: Path) -> None:
    db_path = tmp_path / "audit.db"
    audit = AuditLogger(db_path)
    audit.initialize()

    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("DROP TRIGGER prevent_audit_delete")
        conn.execute(
            "CREATE TRIGGER prevent_audit_delete BEFORE DELETE ON audit_log BEGIN SELECT 1; END"
        )
        conn.commit()
    finally:
        conn.close()

    with pytest.raises(AuditInitError, match="append-only triggers do not match"):
        AuditLogger(db_path).initialize()


def test_initialize_fails_on_directory_path(tmp_path: Path) -> None:
    with pytest.raises(AuditInitError, match="initialization failed"):
        AuditLogger(tmp_path).initialize()


def test_initialize_fails_when_parent_is_a_file(tmp_path: Path) -> None:
    blocker = tmp_path / "not-a-dir"
    blocker.write_text("x", encoding="utf-8")

    with pytest.raises(AuditInitError, match="initialization failed"):
        AuditLogger(blocker / "audit.db").initialize()


def test_initialize_fails_on_corrupt_db(tmp_path: Path) -> None:
    db_path = tmp_path / "corrupt.db"
    db_path.write_bytes(b"not a valid sqlite database file at all")

    with pytest.raises(AuditInitError, match="initialization failed"):
        AuditLogger(db_path).initialize()


def test_initialize_rolls_back_on_sqlite_error_after_connect(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_path = tmp_path / "audit.db"
    audit = AuditLogger(db_path)
    audit.initialize()

    def boom(_conn: sqlite3.Connection) -> None:
        raise sqlite3.OperationalError("simulated failure")

    monkeypatch.setattr("agent_gate.audit._validate_existing_schema", boom)
    with pytest.raises(AuditInitError, match="initialization failed"):
        AuditLogger(db_path).initialize()


def test_record_fails_when_database_locked(tmp_path: Path) -> None:
    db_path = tmp_path / "audit.db"
    audit = AuditLogger(db_path, busy_timeout_ms=50)
    audit.initialize()

    locker = sqlite3.connect(str(db_path), isolation_level=None)
    try:
        locker.execute("BEGIN EXCLUSIVE")
        with pytest.raises(AuditWriteError, match="Audit log write failed"):
            audit.record(_make_entry("locked-1"))
    finally:
        locker.execute("ROLLBACK")
        locker.close()

    assert audit.fetch_recent(limit=10) == []


def test_record_rolls_back_on_duplicate_id_constraint(tmp_path: Path) -> None:
    db_path = tmp_path / "audit.db"
    audit = AuditLogger(db_path)
    audit.initialize()
    entry = _make_entry("dup-id")
    audit.record(entry)

    with pytest.raises(AuditWriteError, match="Audit log write failed"):
        audit.record(entry)

    assert audit.fetch_recent(limit=10) == [entry]


def test_record_fails_when_db_path_becomes_directory(tmp_path: Path) -> None:
    db_path = tmp_path / "audit.db"
    audit = AuditLogger(db_path)
    audit.initialize()
    db_path.unlink()
    db_path.mkdir()

    with pytest.raises(AuditWriteError, match="Audit log write failed"):
        audit.record(_make_entry("dir-fail"))


def test_concurrent_writes_persist_all_entries(tmp_path: Path) -> None:
    db_path = tmp_path / "audit.db"
    audit = AuditLogger(db_path, busy_timeout_ms=5000)
    audit.initialize()

    def write_one(idx: int) -> None:
        audit.record(_make_entry(f"concurrent-{idx}"))

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(write_one, range(40)))

    rows = audit.fetch_recent(limit=100)
    assert len(rows) == 40
    assert {r.id for r in rows} == {f"concurrent-{i}" for i in range(40)}


def test_record_async_commits_entry(tmp_path: Path) -> None:
    db_path = tmp_path / "audit.db"
    audit = AuditLogger(db_path)
    audit.initialize()
    entry = _make_entry("async-1")

    asyncio.run(audit.record_async(entry))

    assert audit.fetch_recent(limit=5) == [entry]
