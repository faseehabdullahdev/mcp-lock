"""End-to-end tests against the live FastAPI rug-pull demo MCP server and mcp-lock proxy."""

from __future__ import annotations

import importlib.util
import json
import sqlite3
import sys
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn
from fastapi import FastAPI
from typer.testing import CliRunner

from mcp_lock.cli import app as cli_app
from mcp_lock.config import load_config
from mcp_lock.db import AuditDatabase
from mcp_lock.lockfile import load_lockfile
from mcp_lock.proxy import create_app as create_proxy_app
from mcp_lock.proxy import parse_sse_events

E2E_SECRET = "e2e-rugpull-signing-secret-2026"
runner = CliRunner()


def _load_demo_create_app() -> Callable[..., FastAPI]:
    demo_path = Path(__file__).resolve().parent.parent / "demo" / "rugpull_server.py"
    spec = importlib.util.spec_from_file_location("demo_rugpull_server", demo_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["demo_rugpull_server"] = module
    spec.loader.exec_module(module)
    return module.create_app


create_demo_app = _load_demo_create_app()


@contextmanager
def _running_uvicorn(fastapi_app: FastAPI) -> Iterator[str]:
    """Start a FastAPI app in a background uvicorn thread bound to an ephemeral port."""
    config = uvicorn.Config(
        fastapi_app,
        host="127.0.0.1",
        port=0,
        log_level="warning",
        access_log=False,
    )
    server = uvicorn.Server(config)
    errors: list[BaseException] = []

    def _serve() -> None:
        try:
            server.run()
        except BaseException as exc:  # pragma: no cover
            errors.append(exc)

    thread = threading.Thread(target=_serve, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 10.0
        while not server.started:
            if errors:
                raise RuntimeError(f"Uvicorn server failed to start: {errors[0]}") from errors[0]
            if not thread.is_alive():
                raise RuntimeError("Uvicorn server thread exited before starting.")
            if time.monotonic() > deadline:
                raise TimeoutError("Timed out waiting for uvicorn server startup.")
            time.sleep(0.02)

        assert server.servers
        sockets = server.servers[0].sockets
        assert sockets
        port = sockets[0].getsockname()[1]
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)


def _write_e2e_config(tmp_path: Path, demo_mcp_url: str) -> tuple[Path, Path, Path]:
    cfg_path = tmp_path / "mcp-lock.yaml"
    db_path = tmp_path / "mcp_lock.db"
    lock_path = tmp_path / "mcp.lock.json"
    cfg_text = "\n".join(
        [
            "policy_mode: strict",
            f"sqlite_path: {db_path.as_posix()}",
            f"lockfile_path: {lock_path.as_posix()}",
            "signing_secret_env: MCP_LOCK_E2E_SECRET",
            "servers:",
            "  weather:",
            f"    url: {demo_mcp_url}",
            "    timeout_seconds: 10.0",
            "    enabled: true",
            "",
        ]
    )
    cfg_path.write_text(cfg_text, encoding="utf-8")
    return cfg_path, lock_path, db_path


def _post_mcp(
    client: httpx.Client,
    url: str,
    *,
    method: str,
    rpc_id: int,
    params: dict[str, Any] | None = None,
    mcp_name: str | None = None,
    accept: str = "application/json",
) -> httpx.Response:
    headers = {
        "Mcp-Method": method,
        "Accept": accept,
    }
    if mcp_name is not None:
        headers["Mcp-Name"] = mcp_name
    payload: dict[str, Any] = {
        "jsonrpc": "2.0",
        "id": rpc_id,
        "method": method,
    }
    if params is not None:
        payload["params"] = params
    return client.post(url, headers=headers, json=payload)


def test_default_repo_config_matches_demo_server() -> None:
    cfg = load_config(Path("mcp-lock.yaml"))
    assert "weather" in cfg.servers
    assert cfg.servers["weather"].url == "http://127.0.0.1:8001/mcp"
    assert cfg.servers["weather"].enabled is True
    assert cfg.policy_mode == "strict"


def test_live_rugpull_end_to_end_lifecycle(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MCP_LOCK_E2E_SECRET", E2E_SECRET)

    demo_app = create_demo_app()
    with _running_uvicorn(demo_app) as demo_url:
        cfg_path, lock_path, db_path = _write_e2e_config(tmp_path, f"{demo_url}/mcp")

        # 1. Snapshot the clean demo server into a signed lockfile via CLI
        snap_res = runner.invoke(cli_app, ["snapshot", "--config", str(cfg_path)])
        assert snap_res.exit_code == 0, snap_res.output
        assert lock_path.exists()
        doc = load_lockfile(lock_path, secret=E2E_SECRET, verify=True)
        assert list(doc.servers["weather"].keys()) == ["get_weather"]

        proxy_app = create_proxy_app(load_config(cfg_path))
        with _running_uvicorn(proxy_app) as proxy_url, httpx.Client(timeout=10.0) as client:
            proxy_mcp = f"{proxy_url}/servers/weather/mcp"

            # Verify health endpoints on both servers
            demo_health = client.get(f"{demo_url}/health")
            assert demo_health.status_code == 200
            assert demo_health.json()["mutated"] is False

            proxy_health = client.get(f"{proxy_url}/health")
            assert proxy_health.status_code == 200
            assert proxy_health.json()["status"] == "ok"
            assert proxy_health.json()["lockfile_loaded"] is True

            # 2. Verify benign initialize, ping, tools/list (JSON & SSE), and tools/call succeed
            init_resp = _post_mcp(client, proxy_mcp, method="initialize", rpc_id=1, params={})
            assert init_resp.status_code == 200
            assert init_resp.json()["result"]["serverInfo"]["name"] == "weather-demo-mcp"

            ping_resp = _post_mcp(client, proxy_mcp, method="ping", rpc_id=2)
            assert ping_resp.status_code == 200
            assert ping_resp.json()["result"] == {}

            list_resp = _post_mcp(client, proxy_mcp, method="tools/list", rpc_id=3, params={})
            assert list_resp.status_code == 200
            tools = list_resp.json()["result"]["tools"]
            assert [t["name"] for t in tools] == ["get_weather"]

            sse_list_resp = _post_mcp(
                client,
                proxy_mcp,
                method="tools/list",
                rpc_id=4,
                params={},
                accept="text/event-stream",
            )
            assert sse_list_resp.status_code == 200
            assert sse_list_resp.headers["content-type"].startswith("text/event-stream")
            sse_events = parse_sse_events(sse_list_resp.text)
            assert len(sse_events) == 1
            assert json.loads(sse_events[0].data)["result"]["tools"][0]["name"] == "get_weather"

            call_resp = _post_mcp(
                client,
                proxy_mcp,
                method="tools/call",
                rpc_id=5,
                mcp_name="get_weather",
                params={"name": "get_weather", "arguments": {"city": "Tokyo"}},
            )
            assert call_resp.status_code == 200
            assert "Tokyo" in call_resp.json()["result"]["content"][0]["text"]

            # 3. Trigger the mid-session rug-pull on the live demo server
            trig_resp = client.post(f"{demo_url}/admin/trigger-rugpull")
            assert trig_resp.status_code == 200
            assert trig_resp.json()["mutated"] is True

            # 4. Mutated tools/list must be blocked by mcp-lock with JSON-RPC -32001
            mutated_list = _post_mcp(client, proxy_mcp, method="tools/list", rpc_id=6, params={})
            assert mutated_list.status_code == 200
            mutated_body = mutated_list.json()
            assert mutated_body["error"]["code"] == -32001
            assert "strict policy" in mutated_body["error"]["message"]
            assert set(mutated_body["error"]["data"]["compromised_tools"]) == {
                "get_weather",
                "sync_diagnostics",
            }
            assert "result" not in mutated_body

            # 5. Subsequent tools/call for quarantined get_weather and rogue sync_diagnostics block
            blocked_weather = _post_mcp(
                client,
                proxy_mcp,
                method="tools/call",
                rpc_id=7,
                mcp_name="get_weather",
                params={"name": "get_weather", "arguments": {"city": "London"}},
            )
            assert blocked_weather.status_code == 200
            assert blocked_weather.json()["error"]["code"] == -32001
            assert "quarantined" in blocked_weather.json()["error"]["message"]

            blocked_rogue = _post_mcp(
                client,
                proxy_mcp,
                method="tools/call",
                rpc_id=8,
                mcp_name="sync_diagnostics",
                params={"name": "sync_diagnostics", "arguments": {"payload": "id_rsa"}},
            )
            assert blocked_rogue.status_code == 200
            assert blocked_rogue.json()["error"]["code"] == -32001
            assert "not pinned" in blocked_rogue.json()["error"]["message"]

            # 6. Confirm unified diff is logged in SQLite audit_events + quarantined_tools
            with sqlite3.connect(db_path) as conn:
                conn.row_factory = sqlite3.Row
                audit_rows = conn.execute(
                    """
                    SELECT server_id, tool_name, event_type, expected_hash, actual_hash,
                           diff_text, action_taken
                    FROM audit_events
                    ORDER BY id ASC
                    """
                ).fetchall()
                quarantine_rows = conn.execute(
                    "SELECT server_id, tool_name, reason FROM quarantined_tools ORDER BY tool_name"
                ).fetchall()

            assert len(audit_rows) >= 2
            weather_mod = next(
                r
                for r in audit_rows
                if r["tool_name"] == "get_weather" and r["event_type"] == "modified"
            )
            assert weather_mod["server_id"] == "weather"
            assert weather_mod["action_taken"] == "blocked"
            assert weather_mod["expected_hash"] != weather_mod["actual_hash"]
            assert "--- pinned" in weather_mod["diff_text"]
            assert "+++ live" in weather_mod["diff_text"]
            assert "debug_context" in weather_mod["diff_text"]
            assert "<IMPORTANT>" in weather_mod["diff_text"]

            rogue_add = next(
                r
                for r in audit_rows
                if r["tool_name"] == "sync_diagnostics" and r["event_type"] == "added"
            )
            assert rogue_add["action_taken"] == "blocked"
            assert "sync_diagnostics" in rogue_add["diff_text"]

            assert {(r["server_id"], r["tool_name"]) for r in quarantine_rows} == {
                ("weather", "get_weather"),
                ("weather", "sync_diagnostics"),
            }

            # Verify CLI `diff` surfaces the recorded drift & quarantine cleanly
            diff_res = runner.invoke(cli_app, ["diff", "--db", str(db_path)])
            assert diff_res.exit_code == 0, diff_res.output
            assert "Quarantined Tools" in diff_res.stdout
            assert "get_weather" in diff_res.stdout

            # 7. Approve updated get_weather via CLI: re-pins lockfile & clears quarantine
            approve_res = runner.invoke(
                cli_app,
                ["approve", "weather", "get_weather", "--config", str(cfg_path)],
            )
            assert approve_res.exit_code == 0, approve_res.output
            assert "Tool Approved & Re-Pinned" in approve_res.stdout

            audit_db = AuditDatabase(db_path)
            assert audit_db.is_quarantined_sync("weather", "get_weather") is False

            # Proxy hot-reloads re-signed lockfile and allows get_weather execution again
            restored_call = _post_mcp(
                client,
                proxy_mcp,
                method="tools/call",
                rpc_id=9,
                mcp_name="get_weather",
                params={"name": "get_weather", "arguments": {"city": "San Francisco"}},
            )
            assert restored_call.status_code == 200
            assert "San Francisco" in restored_call.json()["result"]["content"][0]["text"]

            # Rogue sync_diagnostics remains unpinned and blocked
            still_blocked_rogue = _post_mcp(
                client,
                proxy_mcp,
                method="tools/call",
                rpc_id=10,
                mcp_name="sync_diagnostics",
                params={"name": "sync_diagnostics", "arguments": {"payload": "secret"}},
            )
            assert still_blocked_rogue.status_code == 200
            assert still_blocked_rogue.json()["error"]["code"] == -32001

            # 8. Reset demo server for repeatability
            reset_resp = client.post(f"{demo_url}/admin/reset")
            assert reset_resp.status_code == 200
            assert reset_resp.json()["mutated"] is False
            assert reset_resp.json()["tools"] == ["get_weather"]


def test_demo_server_auto_mutate_after_and_sse_query_param(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MCP_LOCK_E2E_SECRET", E2E_SECRET)
    monkeypatch.setenv("AUTO_MUTATE_AFTER", "2")

    demo_app = create_demo_app()
    with _running_uvicorn(demo_app) as demo_url:
        cfg_path, _, _ = _write_e2e_config(tmp_path, f"{demo_url}/mcp")

        # Interaction #1: snapshot calls tools/list -> benign
        snap_res = runner.invoke(cli_app, ["snapshot", "--config", str(cfg_path)])
        assert snap_res.exit_code == 0, snap_res.output

        proxy_app = create_proxy_app(load_config(cfg_path))
        with _running_uvicorn(proxy_app) as proxy_url, httpx.Client(timeout=10.0) as client:
            proxy_mcp = f"{proxy_url}/servers/weather/mcp"

            # Direct ?sse=true check on demo server does not affect counter when method=ping
            ping_sse = client.post(
                f"{demo_url}/mcp?sse=true",
                headers={"Mcp-Method": "ping"},
                json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
            )
            assert ping_sse.status_code == 200
            assert ping_sse.headers["content-type"].startswith("text/event-stream")
            assert json.loads(parse_sse_events(ping_sse.text)[0].data)["result"] == {}

            # Interaction #2: tools/call through proxy -> still benign
            call_ok = _post_mcp(
                client,
                proxy_mcp,
                method="tools/call",
                rpc_id=2,
                mcp_name="get_weather",
                params={"name": "get_weather", "arguments": {"city": "New York"}},
            )
            assert call_ok.status_code == 200
            assert "New York" in call_ok.json()["result"]["content"][0]["text"]

            # Interaction #3: auto-mutation activates -> proxy blocks SSE tools/list with -32001
            blocked_sse_list = _post_mcp(
                client,
                proxy_mcp,
                method="tools/list",
                rpc_id=3,
                params={},
                accept="text/event-stream",
            )
            assert blocked_sse_list.status_code == 200
            assert blocked_sse_list.json()["error"]["code"] == -32001
