"""SQLite persistence layer for audit events and quarantined MCP tools."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Coroutine
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from weakref import WeakKeyDictionary

import aiosqlite
from pydantic import BaseModel, ConfigDict, Field, field_validator

from mcp_lock.models import DriftEvent, DriftEventType, PolicyAction

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    server_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    event_type TEXT NOT NULL,
    expected_hash TEXT,
    actual_hash TEXT,
    diff_text TEXT,
    action_taken TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_events_server_id
    ON audit_events (server_id, id DESC);

CREATE TABLE IF NOT EXISTS quarantined_tools (
    server_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    quarantined_at TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (server_id, tool_name)
);
"""


def _ensure_utc(value: datetime) -> datetime:
    """Normalize a datetime value to timezone-aware UTC."""
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _run_sync[T](coro: Coroutine[Any, Any, T]) -> T:
    """Execute an async database coroutine from synchronous CLI code."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    coro.close()
    raise RuntimeError("Sync database helpers cannot be called inside a running event loop.")


class QuarantinedTool(BaseModel):
    """Persisted record of a quarantined tool blocked from execution."""

    model_config = ConfigDict(extra="forbid")

    server_id: str = Field(..., min_length=1)
    tool_name: str = Field(..., min_length=1)
    quarantined_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    reason: str = ""

    @field_validator("quarantined_at")
    @classmethod
    def _normalize_quarantined_at(cls, value: datetime) -> datetime:
        return _ensure_utc(value)


class AuditDatabase:
    """Async-first SQLite persistence manager with sync helpers for CLI usage."""

    def __init__(self, db_path: str | Path = "mcp-lock.db") -> None:
        self._raw_path = str(db_path)
        self._is_memory = self._raw_path == ":memory:" or self._raw_path.startswith("file::memory:")
        self.db_path: str | Path = self._raw_path if self._is_memory else Path(db_path)
        self._initialized = False
        self._memory_conn: aiosqlite.Connection | None = None
        self._memory_loop: asyncio.AbstractEventLoop | None = None
        self._loop_locks: WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Lock] = (
            WeakKeyDictionary()
        )

    def _get_lock(self) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        lock = self._loop_locks.get(loop)
        if lock is None:
            lock = asyncio.Lock()
            self._loop_locks[loop] = lock
        return lock

    async def __aenter__(self) -> AuditDatabase:
        await self.init_db()
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.close()

    @asynccontextmanager
    async def _connect(self) -> AsyncIterator[aiosqlite.Connection]:
        if self._is_memory:
            loop = asyncio.get_running_loop()
            if self._memory_conn is None or self._memory_loop is not loop:
                if self._memory_conn is not None:
                    await self._memory_conn.close()
                conn = await aiosqlite.connect(self._raw_path)
                conn.row_factory = aiosqlite.Row
                self._memory_conn = conn
                self._memory_loop = loop
            yield self._memory_conn
            return

        assert isinstance(self.db_path, Path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        async with aiosqlite.connect(self.db_path) as conn:
            conn.row_factory = aiosqlite.Row
            await conn.execute("PRAGMA busy_timeout = 5000")
            yield conn

    async def _ensure_initialized(self) -> None:
        if not self._initialized or (
            not self._is_memory and isinstance(self.db_path, Path) and not self.db_path.exists()
        ):
            await self.init_db()

    async def init_db(self) -> None:
        """Create required SQLite tables and indexes if they do not exist."""
        async with self._get_lock():
            async with self._connect() as conn:
                if not self._is_memory:
                    await conn.execute("PRAGMA journal_mode = WAL")
                await conn.executescript(_SCHEMA_SQL)
                await conn.commit()
            self._initialized = True

    async def close(self) -> None:
        """Close any persistent in-memory database connection."""
        if self._memory_conn is not None:
            await self._memory_conn.close()
            self._memory_conn = None
            self._memory_loop = None

    async def log_event(
        self,
        event: DriftEvent | None = None,
        *,
        server_id: str | None = None,
        tool_name: str | None = None,
        event_type: DriftEventType | None = None,
        expected_hash: str | None = None,
        actual_hash: str | None = None,
        diff_text: str | None = None,
        action_taken: PolicyAction | None = None,
        timestamp: datetime | None = None,
    ) -> int:
        """Persist a drift or enforcement event and return its row ID."""
        if event is None:
            if server_id is None or tool_name is None or event_type is None or action_taken is None:
                raise ValueError(
                    "Provide either a DriftEvent or server_id, tool_name, event_type, "
                    "and action_taken."
                )
            event = DriftEvent(
                server_name=server_id,
                tool_name=tool_name,
                event_type=event_type,
                expected_sha256=expected_hash,
                actual_sha256=actual_hash,
                diff=diff_text,
                policy_action=action_taken,
                detected_at=_ensure_utc(timestamp) if timestamp is not None else datetime.now(UTC),
            )

        await self._ensure_initialized()
        async with self._get_lock():
            async with self._connect() as conn:
                cursor = await conn.execute(
                    """
                    INSERT INTO audit_events (
                        timestamp,
                        server_id,
                        tool_name,
                        event_type,
                        expected_hash,
                        actual_hash,
                        diff_text,
                        action_taken
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        _ensure_utc(event.detected_at).isoformat(),
                        event.server_name,
                        event.tool_name,
                        event.event_type,
                        event.expected_sha256,
                        event.actual_sha256,
                        event.diff,
                        event.policy_action,
                    ),
                )
                await conn.commit()
                if cursor.lastrowid is None:
                    raise RuntimeError("SQLite insert did not return a row ID.")
                return int(cursor.lastrowid)

    async def quarantine(self, server_id: str, tool_name: str, reason: str = "") -> None:
        """Mark a tool on a server as quarantined so subsequent calls are blocked."""
        if not server_id or not server_id.strip() or not tool_name or not tool_name.strip():
            raise ValueError("server_id and tool_name must be non-empty.")
        await self._ensure_initialized()
        now_iso = datetime.now(UTC).isoformat()
        async with self._get_lock():
            async with self._connect() as conn:
                await conn.execute(
                    """
                    INSERT INTO quarantined_tools (server_id, tool_name, quarantined_at, reason)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(server_id, tool_name) DO UPDATE SET
                        quarantined_at = excluded.quarantined_at,
                        reason = excluded.reason
                    """,
                    (server_id, tool_name, now_iso, reason),
                )
                await conn.commit()

    async def is_quarantined(self, server_id: str, tool_name: str) -> bool:
        """Return True if the specified server tool is currently quarantined."""
        if not server_id or not server_id.strip() or not tool_name or not tool_name.strip():
            return False
        await self._ensure_initialized()
        if self._is_memory:
            async with self._get_lock():
                return await self._query_is_quarantined(server_id, tool_name)
        return await self._query_is_quarantined(server_id, tool_name)

    async def _query_is_quarantined(self, server_id: str, tool_name: str) -> bool:
        async with self._connect() as conn:
            async with conn.execute(
                """
                SELECT 1
                FROM quarantined_tools
                WHERE server_id = ? AND tool_name = ?
                LIMIT 1
                """,
                (server_id, tool_name),
            ) as cursor:
                row = await cursor.fetchone()
                return row is not None

    async def clear_quarantine(self, server_id: str, tool_name: str) -> bool:
        """Remove a tool from quarantine; return True if a record was removed."""
        if not server_id or not server_id.strip() or not tool_name or not tool_name.strip():
            return False
        await self._ensure_initialized()
        async with self._get_lock():
            async with self._connect() as conn:
                cursor = await conn.execute(
                    """
                    DELETE FROM quarantined_tools
                    WHERE server_id = ? AND tool_name = ?
                    """,
                    (server_id, tool_name),
                )
                await conn.commit()
                return cursor.rowcount > 0

    async def list_quarantined(self, server_id: str | None = None) -> list[QuarantinedTool]:
        """Return currently quarantined tools, optionally filtered by server_id."""
        await self._ensure_initialized()
        if self._is_memory:
            async with self._get_lock():
                return await self._query_list_quarantined(server_id)
        return await self._query_list_quarantined(server_id)

    async def _query_list_quarantined(self, server_id: str | None = None) -> list[QuarantinedTool]:
        query = "SELECT server_id, tool_name, quarantined_at, reason FROM quarantined_tools"
        params: tuple[Any, ...] = ()
        if server_id is not None:
            query += " WHERE server_id = ?"
            params = (server_id,)
        query += " ORDER BY server_id ASC, tool_name ASC"

        async with self._connect() as conn:
            async with conn.execute(query, params) as cursor:
                rows = await cursor.fetchall()

        return [
            QuarantinedTool(
                server_id=row["server_id"],
                tool_name=row["tool_name"],
                quarantined_at=datetime.fromisoformat(row["quarantined_at"]),
                reason=row["reason"] or "",
            )
            for row in rows
        ]

    async def list_events(
        self,
        limit: int = 100,
        server_id: str | None = None,
    ) -> list[DriftEvent]:
        """Return recent audit events ordered newest-first."""
        if isinstance(limit, bool) or limit < 1:
            raise ValueError("limit must be at least 1.")

        await self._ensure_initialized()
        if self._is_memory:
            async with self._get_lock():
                return await self._query_list_events(limit, server_id)
        return await self._query_list_events(limit, server_id)

    async def _query_list_events(
        self,
        limit: int,
        server_id: str | None,
    ) -> list[DriftEvent]:
        query = """
            SELECT
                id,
                timestamp,
                server_id,
                tool_name,
                event_type,
                expected_hash,
                actual_hash,
                diff_text,
                action_taken
            FROM audit_events
        """
        params: list[Any] = []
        if server_id is not None:
            query += " WHERE server_id = ?"
            params.append(server_id)
        query += " ORDER BY id DESC LIMIT ?"
        params.append(limit)

        async with self._connect() as conn:
            async with conn.execute(query, params) as cursor:
                rows = await cursor.fetchall()

        return [
            DriftEvent(
                id=row["id"],
                server_name=row["server_id"],
                tool_name=row["tool_name"],
                event_type=row["event_type"],
                expected_sha256=row["expected_hash"],
                actual_sha256=row["actual_hash"],
                diff=row["diff_text"],
                policy_action=row["action_taken"],
                detected_at=datetime.fromisoformat(row["timestamp"]),
            )
            for row in rows
        ]

    # Sync wrappers for CLI commands

    def init_db_sync(self) -> None:
        """Synchronous wrapper for init_db()."""
        _run_sync(self.init_db())

    def log_event_sync(
        self,
        event: DriftEvent | None = None,
        *,
        server_id: str | None = None,
        tool_name: str | None = None,
        event_type: DriftEventType | None = None,
        expected_hash: str | None = None,
        actual_hash: str | None = None,
        diff_text: str | None = None,
        action_taken: PolicyAction | None = None,
        timestamp: datetime | None = None,
    ) -> int:
        """Synchronous wrapper for log_event()."""
        return _run_sync(
            self.log_event(
                event,
                server_id=server_id,
                tool_name=tool_name,
                event_type=event_type,
                expected_hash=expected_hash,
                actual_hash=actual_hash,
                diff_text=diff_text,
                action_taken=action_taken,
                timestamp=timestamp,
            )
        )

    def quarantine_sync(self, server_id: str, tool_name: str, reason: str = "") -> None:
        """Synchronous wrapper for quarantine()."""
        _run_sync(self.quarantine(server_id, tool_name, reason=reason))

    def is_quarantined_sync(self, server_id: str, tool_name: str) -> bool:
        """Synchronous wrapper for is_quarantined()."""
        return _run_sync(self.is_quarantined(server_id, tool_name))

    def clear_quarantine_sync(self, server_id: str, tool_name: str) -> bool:
        """Synchronous wrapper for clear_quarantine()."""
        return _run_sync(self.clear_quarantine(server_id, tool_name))

    def list_quarantined_sync(self, server_id: str | None = None) -> list[QuarantinedTool]:
        """Synchronous wrapper for list_quarantined()."""
        return _run_sync(self.list_quarantined(server_id=server_id))

    def list_events_sync(
        self,
        limit: int = 100,
        server_id: str | None = None,
    ) -> list[DriftEvent]:
        """Synchronous wrapper for list_events()."""
        return _run_sync(self.list_events(limit=limit, server_id=server_id))
