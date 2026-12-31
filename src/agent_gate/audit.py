"""Append-only SQLite audit log for agent-gate decisions."""

from __future__ import annotations

import sqlite3
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import cast

import anyio

from agent_gate.policy.schema import DecisionAction

SCHEMA_VERSION = 1

_CREATE_TABLE_SQL = """
CREATE TABLE audit_log (
    id TEXT PRIMARY KEY NOT NULL,
    timestamp_utc TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    tool TEXT NOT NULL,
    action TEXT NOT NULL CHECK (action IN ('allow', 'deny', 'needs_approval')),
    rule_id TEXT,
    reason_code TEXT NOT NULL,
    policy_hash TEXT NOT NULL
)
"""

_CREATE_INDEX_SQL = "CREATE INDEX idx_audit_log_timestamp ON audit_log (timestamp_utc)"

_UPDATE_TRIGGER_NAME = "prevent_audit_update"
_DELETE_TRIGGER_NAME = "prevent_audit_delete"

_CREATE_UPDATE_TRIGGER_SQL = (
    "CREATE TRIGGER prevent_audit_update BEFORE UPDATE ON audit_log "
    "BEGIN "
    "SELECT RAISE(ABORT, 'audit_log is append-only: UPDATE is forbidden'); "
    "END"
)

_CREATE_DELETE_TRIGGER_SQL = (
    "CREATE TRIGGER prevent_audit_delete BEFORE DELETE ON audit_log "
    "BEGIN "
    "SELECT RAISE(ABORT, 'audit_log is append-only: DELETE is forbidden'); "
    "END"
)

_EXPECTED_COLUMNS: list[tuple[str, str, int, object, int]] = [
    ("id", "TEXT", 1, None, 1),
    ("timestamp_utc", "TEXT", 1, None, 0),
    ("agent_id", "TEXT", 1, None, 0),
    ("tool", "TEXT", 1, None, 0),
    ("action", "TEXT", 1, None, 0),
    ("rule_id", "TEXT", 0, None, 0),
    ("reason_code", "TEXT", 1, None, 0),
    ("policy_hash", "TEXT", 1, None, 0),
]

_EXPECTED_ACTION_CHECK = "check (action in ('allow', 'deny', 'needs_approval'))"

_INSERT_AUDIT_SQL = (
    "INSERT INTO audit_log "
    "(id, timestamp_utc, agent_id, tool, action, rule_id, reason_code, policy_hash) "
    "VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
)

_SELECT_RECENT_SQL = (
    "SELECT id, timestamp_utc, agent_id, tool, action, rule_id, reason_code, policy_hash "
    "FROM audit_log ORDER BY rowid DESC LIMIT ?"
)

_COUNT_OBJECTS_SQL = (
    "SELECT COUNT(*) FROM sqlite_master "
    "WHERE type IN ('table', 'trigger', 'index') AND name NOT LIKE 'sqlite_%'"
)

_SELECT_TABLE_SQL = "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'audit_log'"

_SELECT_TRIGGERS_SQL = (
    "SELECT name, sql FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'audit_log'"
)


class AuditInitError(RuntimeError):
    """Raised when the audit database cannot be initialized or fails integrity checks."""


class AuditWriteError(RuntimeError):
    """Raised when committing an audit entry fails."""


@dataclass(frozen=True, slots=True)
class AuditEntry:
    """Single immutable audit record stored in SQLite.

    Never carries raw tool arguments or request context.
    """

    id: str
    timestamp_utc: str
    agent_id: str
    tool: str
    action: DecisionAction
    rule_id: str | None
    reason_code: str
    policy_hash: str


def _normalize_sql(sql: str) -> str:
    return " ".join(sql.strip().rstrip(";").split()).lower()


_EXPECTED_TRIGGERS: dict[str, str] = {
    _UPDATE_TRIGGER_NAME: _normalize_sql(_CREATE_UPDATE_TRIGGER_SQL),
    _DELETE_TRIGGER_NAME: _normalize_sql(_CREATE_DELETE_TRIGGER_SQL),
}


def _validate_existing_schema(conn: sqlite3.Connection) -> None:
    version_row = conn.execute("PRAGMA user_version").fetchone()
    if version_row is None or int(version_row[0]) != SCHEMA_VERSION:
        raise AuditInitError("Audit database schema version mismatch.")

    table_row = conn.execute(_SELECT_TABLE_SQL).fetchone()
    if table_row is None or not isinstance(table_row[0], str):
        raise AuditInitError("Audit database is missing required audit_log table.")

    if _EXPECTED_ACTION_CHECK not in _normalize_sql(table_row[0]):
        raise AuditInitError("Audit database table constraint does not match expected schema.")

    col_rows = conn.execute("PRAGMA table_info(audit_log)").fetchall()
    actual_cols = [(str(r[1]), str(r[2]), int(r[3]), r[4], int(r[5])) for r in col_rows]
    if actual_cols != _EXPECTED_COLUMNS:
        raise AuditInitError("Audit database columns do not match expected schema.")

    trigger_rows = conn.execute(_SELECT_TRIGGERS_SQL).fetchall()
    actual_triggers = {str(name): _normalize_sql(str(sql)) for name, sql in trigger_rows}

    if actual_triggers != _EXPECTED_TRIGGERS:
        raise AuditInitError("Audit database append-only triggers do not match expected schema.")


def _rollback_quietly(conn: sqlite3.Connection) -> None:
    if conn.in_transaction:
        conn.execute("ROLLBACK")


class AuditLogger:
    """Thread-safe, append-only SQLite audit store with WAL durability."""

    def __init__(self, db_path: Path, *, busy_timeout_ms: int = 5000) -> None:
        if isinstance(busy_timeout_ms, bool) or busy_timeout_ms < 1:
            raise ValueError("busy_timeout_ms must be a positive integer.")
        self._db_path = db_path
        self._busy_timeout_ms = busy_timeout_ms
        self._lock = threading.Lock()

    @property
    def db_path(self) -> Path:
        """Return the configured SQLite database file path."""
        return self._db_path

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            str(self._db_path),
            timeout=self._busy_timeout_ms / 1000.0,
            isolation_level=None,
        )
        conn.execute(f"PRAGMA busy_timeout = {self._busy_timeout_ms}")
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA recursive_triggers = ON")
        conn.execute("PRAGMA synchronous = FULL")
        return conn

    def initialize(self) -> None:
        """Create a new audit DB or strictly validate an existing one."""
        with self._lock:
            try:
                self._db_path.parent.mkdir(parents=True, exist_ok=True)
                conn = self._connect()
            except (sqlite3.Error, OSError):
                raise AuditInitError("Audit database initialization failed.") from None

            try:
                conn.execute("PRAGMA journal_mode = WAL")

                version_row = conn.execute("PRAGMA user_version").fetchone()
                user_version = int(version_row[0]) if version_row is not None else 0
                count_row = conn.execute(_COUNT_OBJECTS_SQL).fetchone()
                object_count = int(count_row[0]) if count_row is not None else 0

                if user_version == 0 and object_count == 0:
                    conn.execute("BEGIN IMMEDIATE")
                    conn.execute(_CREATE_TABLE_SQL)
                    conn.execute(_CREATE_INDEX_SQL)
                    conn.execute(_CREATE_UPDATE_TRIGGER_SQL)
                    conn.execute(_CREATE_DELETE_TRIGGER_SQL)
                    conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
                    conn.execute("COMMIT")
                else:
                    _validate_existing_schema(conn)
            except AuditInitError:
                _rollback_quietly(conn)
                raise
            except (sqlite3.Error, OSError):
                _rollback_quietly(conn)
                raise AuditInitError("Audit database initialization failed.") from None
            finally:
                conn.close()

    def record(self, entry: AuditEntry) -> None:
        """Commit a single audit entry synchronously using plain INSERT."""
        with self._lock:
            conn: sqlite3.Connection | None = None
            try:
                conn = self._connect()
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    _INSERT_AUDIT_SQL,
                    (
                        entry.id,
                        entry.timestamp_utc,
                        entry.agent_id,
                        entry.tool,
                        entry.action,
                        entry.rule_id,
                        entry.reason_code,
                        entry.policy_hash,
                    ),
                )
                conn.execute("COMMIT")
            except (sqlite3.Error, OSError):
                if conn is not None:
                    _rollback_quietly(conn)
                raise AuditWriteError("Audit log write failed.") from None
            finally:
                if conn is not None:
                    conn.close()

    async def record_async(self, entry: AuditEntry) -> None:
        """Commit an audit entry off the asyncio event loop."""
        await anyio.to_thread.run_sync(self.record, entry)

    def fetch_recent(self, limit: int = 50) -> list[AuditEntry]:
        """Return the most recent audit entries ordered newest-first."""
        if isinstance(limit, bool) or limit < 1:
            raise ValueError("limit must be a positive integer.")
        conn = self._connect()
        try:
            rows = conn.execute(_SELECT_RECENT_SQL, (limit,)).fetchall()
        finally:
            conn.close()

        return [
            AuditEntry(
                id=str(row[0]),
                timestamp_utc=str(row[1]),
                agent_id=str(row[2]),
                tool=str(row[3]),
                action=cast(DecisionAction, str(row[4])),
                rule_id=None if row[5] is None else str(row[5]),
                reason_code=str(row[6]),
                policy_hash=str(row[7]),
            )
            for row in rows
        ]
