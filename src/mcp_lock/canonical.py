"""Deterministic canonical JSON serialization, SHA-256 hashing, and snapshot diffing."""

from __future__ import annotations

import difflib
import hashlib
import json
from collections.abc import Mapping
from typing import Any

from mcp_lock.models import McpTool

SECURITY_FIELDS: tuple[str, ...] = (
    "name",
    "title",
    "description",
    "inputSchema",
    "outputSchema",
    "annotations",
)

ToolLike = McpTool | Mapping[str, Any]


def extract_security_snapshot(tool: ToolLike) -> dict[str, Any]:
    """Extract only security-relevant fields from an MCP tool definition."""
    if isinstance(tool, McpTool):
        raw: Mapping[str, Any] = tool.model_dump(mode="json", exclude_none=True)
    elif isinstance(tool, Mapping):
        raw = tool
    else:
        raise TypeError(f"Expected McpTool or Mapping, got {type(tool).__name__}")

    return {
        field: raw[field] for field in SECURITY_FIELDS if field in raw and raw[field] is not None
    }


def canonicalize_tool(tool: ToolLike) -> str:
    """Serialize a tool's security-relevant fields into deterministic compact UTF-8 JSON."""
    snapshot = extract_security_snapshot(tool)
    return json.dumps(
        snapshot,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def hash_tool(tool: ToolLike) -> str:
    """Compute the SHA-256 hex digest of a tool's canonical security snapshot."""
    canonical_json = canonicalize_tool(tool)
    return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()


def _snapshot_for_diff(value: ToolLike | str) -> dict[str, Any]:
    """Normalize a tool model, mapping, or JSON string into a security snapshot dict."""
    if isinstance(value, str):
        parsed = json.loads(value)
        if not isinstance(parsed, Mapping):
            raise TypeError(
                f"Expected JSON object for snapshot string, got {type(parsed).__name__}"
            )
        return extract_security_snapshot(parsed)
    return extract_security_snapshot(value)


def diff_tool_snapshots(
    pinned: ToolLike | str,
    live: ToolLike | str,
    *,
    fromfile: str = "pinned",
    tofile: str = "live",
) -> str:
    """Generate a readable unified diff between pinned and live tool security snapshots."""
    pinned_snapshot = _snapshot_for_diff(pinned)
    live_snapshot = _snapshot_for_diff(live)

    pinned_lines = json.dumps(
        pinned_snapshot, indent=2, sort_keys=True, ensure_ascii=False
    ).splitlines()
    live_lines = json.dumps(
        live_snapshot, indent=2, sort_keys=True, ensure_ascii=False
    ).splitlines()

    diff_lines = list(
        difflib.unified_diff(
            pinned_lines,
            live_lines,
            fromfile=fromfile,
            tofile=tofile,
            lineterm="",
        )
    )
    return "\n".join(diff_lines)
