"""Pydantic v2 data models for JSON-RPC 2.0, MCP tools, lockfiles, and drift events."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

DriftEventType = Literal["modified", "added", "removed", "unapproved", "tampered"]
PolicyAction = Literal["blocked", "stripped", "audited", "allowed"]

SERVER_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_SHA256_HEX_PATTERN = re.compile(r"^[0-9a-f]{64}$")


def is_valid_server_id(server_id: str) -> bool:
    """Return True if server_id is a safe single-segment identifier without traversal."""
    return bool(
        isinstance(server_id, str)
        and ".." not in server_id
        and SERVER_ID_PATTERN.fullmatch(server_id)
    )


def validate_server_id(server_id: str) -> str:
    """Validate that server_id is safe against path traversal and injection."""
    if not is_valid_server_id(server_id):
        raise ValueError(
            f"Invalid server_id {server_id!r}: must match ^[A-Za-z0-9][A-Za-z0-9._-]{{0,63}}$ "
            "and must not contain '..'."
        )
    return server_id


def _ensure_utc(value: datetime) -> datetime:
    """Normalize a datetime value to timezone-aware UTC for deterministic serialization."""
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


class JsonRpcError(BaseModel):
    """JSON-RPC 2.0 error object."""

    model_config = ConfigDict(extra="allow")

    code: int
    message: str
    data: Any = None


class JsonRpcRequest(BaseModel):
    """JSON-RPC 2.0 request or notification object."""

    model_config = ConfigDict(extra="allow")

    jsonrpc: Literal["2.0"] = "2.0"
    id: str | int | None = None
    method: str = Field(..., min_length=1)
    params: dict[str, Any] | list[Any] | None = None

    @field_validator("id", mode="before")
    @classmethod
    def _validate_id(cls, value: Any) -> Any:
        if isinstance(value, (bool, float)):
            raise ValueError("JSON-RPC 'id' must be a string, integer, or null (not bool/float).")
        return value

    @field_validator("method")
    @classmethod
    def _validate_method(cls, value: str) -> str:
        if not value.strip() or value != value.strip():
            raise ValueError("JSON-RPC 'method' must not be empty or have outer whitespace.")
        if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in value):
            raise ValueError("JSON-RPC 'method' must not contain whitespace or control characters.")
        return value


class JsonRpcResponse(BaseModel):
    """JSON-RPC 2.0 response object."""

    model_config = ConfigDict(extra="allow")

    jsonrpc: Literal["2.0"] = "2.0"
    id: str | int | None = None
    result: Any = None
    error: JsonRpcError | None = None


class McpTool(BaseModel):
    """MCP tool definition preserving non-security extra fields."""

    model_config = ConfigDict(extra="allow")

    name: str = Field(..., min_length=1)
    title: str | None = None
    description: str | None = None
    inputSchema: dict[str, Any] = Field(default_factory=dict)
    outputSchema: dict[str, Any] | None = None
    annotations: dict[str, Any] | None = None

    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Tool 'name' must not be blank.")
        return value


class LockfileEntry(BaseModel):
    """Pinned cryptographic snapshot for a single approved MCP tool."""

    model_config = ConfigDict(extra="forbid")

    sha256: str = Field(..., min_length=64, max_length=64)
    canonical_snapshot: dict[str, Any]
    approved_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("sha256")
    @classmethod
    def _validate_sha256(cls, value: str) -> str:
        if not _SHA256_HEX_PATTERN.fullmatch(value):
            raise ValueError("sha256 must be a 64-character lowercase hexadecimal digest.")
        return value

    @field_validator("approved_at")
    @classmethod
    def _normalize_approved_at(cls, value: datetime) -> datetime:
        return _ensure_utc(value)


class LockfileDocument(BaseModel):
    """Root signed lockfile document (mcp.lock.json)."""

    model_config = ConfigDict(extra="forbid")

    version: int = Field(default=1, ge=1)
    servers: dict[str, dict[str, LockfileEntry]] = Field(default_factory=dict)
    signature: str | None = None

    @field_validator("version", mode="before")
    @classmethod
    def _validate_version(cls, value: Any) -> Any:
        if isinstance(value, bool):
            raise ValueError("Lockfile 'version' must be an integer, not a boolean.")
        return value

    @field_validator("servers")
    @classmethod
    def _validate_servers(
        cls,
        value: dict[str, dict[str, LockfileEntry]],
    ) -> dict[str, dict[str, LockfileEntry]]:
        for server_id, tools in value.items():
            validate_server_id(server_id)
            for tool_name in tools:
                if not tool_name or not tool_name.strip():
                    raise ValueError(
                        f"Lockfile tool name under server {server_id!r} must not be blank."
                    )
        return value


class DriftEvent(BaseModel):
    """Audit record describing a detected tool drift or policy enforcement event."""

    model_config = ConfigDict(extra="forbid")

    id: int | None = None
    server_name: str = Field(..., min_length=1)
    tool_name: str = Field(..., min_length=1)
    event_type: DriftEventType
    expected_sha256: str | None = None
    actual_sha256: str | None = None
    diff: str | None = None
    policy_action: PolicyAction
    detected_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("detected_at")
    @classmethod
    def _normalize_detected_at(cls, value: datetime) -> datetime:
        return _ensure_utc(value)
