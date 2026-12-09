"""Tests for YAML configuration loading and Pydantic v2 protocol/audit models."""

from __future__ import annotations

from pathlib import Path

import pytest

from mcp_lock.config import LockConfig, UpstreamServerConfig, load_config
from mcp_lock.models import DriftEvent, JsonRpcError, JsonRpcRequest, JsonRpcResponse


def test_load_config_and_secret_lookup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg_path = tmp_path / "mcp-lock.yaml"
    cfg_path.write_text(
        """
policy_mode: strip
sqlite_path: data/audit.db
lockfile_path: locks/mcp.lock.json
webhook_url: https://hooks.example.test/drift
signing_secret_env: CUSTOM_MCP_SECRET
servers:
  github:
    url: https://mcp.example.test/github
    headers:
      Authorization: Bearer token
    timeout_seconds: 15
    enabled: true
""".strip(),
        encoding="utf-8",
    )

    cfg = load_config(cfg_path)
    assert isinstance(cfg, LockConfig)
    assert cfg.policy_mode == "strip"
    assert cfg.sqlite_path == Path("data/audit.db")
    assert cfg.lockfile_path == Path("locks/mcp.lock.json")
    assert cfg.webhook_url == "https://hooks.example.test/drift"
    assert cfg.signing_secret_env == "CUSTOM_MCP_SECRET"
    assert cfg.servers["github"] == UpstreamServerConfig(
        url="https://mcp.example.test/github",
        headers={"Authorization": "Bearer token"},
        timeout_seconds=15.0,
        enabled=True,
    )

    monkeypatch.delenv("CUSTOM_MCP_SECRET", raising=False)
    assert cfg.get_signing_secret() is None
    with pytest.raises(ValueError):
        cfg.require_signing_secret()

    monkeypatch.setenv("CUSTOM_MCP_SECRET", "s3cr3t")
    assert cfg.require_signing_secret() == "s3cr3t"


def test_jsonrpc_and_drift_event_models() -> None:
    req = JsonRpcRequest(id=1, method="tools/call", params={"name": "search"})
    assert req.jsonrpc == "2.0"

    err_resp = JsonRpcResponse(
        id=1,
        error=JsonRpcError(code=-32603, message="Tool drift blocked"),
    )
    assert err_resp.error is not None
    assert err_resp.error.code == -32603

    event = DriftEvent(
        server_name="github",
        tool_name="search",
        event_type="modified",
        expected_sha256="a" * 64,
        actual_sha256="b" * 64,
        diff="--- pinned\n+++ live",
        policy_action="blocked",
    )
    assert event.detected_at.tzinfo is not None
