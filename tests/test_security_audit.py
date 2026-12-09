"""Security audit regression tests covering DoS, malformed inputs, SSE, SQLi, and tamper cases."""

from __future__ import annotations

import importlib.util
import json
import logging
import sys
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from pydantic import ValidationError
from typer.testing import CliRunner

from mcp_lock.cli import CliError, fetch_tools_list
from mcp_lock.cli import app as cli_app
from mcp_lock.config import LockConfig, UpstreamServerConfig
from mcp_lock.db import AuditDatabase
from mcp_lock.lockfile import (
    LockfileTamperError,
    build_lockfile_entry,
    load_lockfile,
    save_lockfile,
)
from mcp_lock.models import LockfileDocument, McpTool, is_valid_server_id
from mcp_lock.proxy import create_app, parse_sse_events


def _load_demo_create_app() -> Callable[..., FastAPI]:
    demo_path = Path(__file__).resolve().parent.parent / "demo" / "rugpull_server.py"
    spec = importlib.util.spec_from_file_location("demo_rugpull_server_audit", demo_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["demo_rugpull_server_audit"] = module
    spec.loader.exec_module(module)
    return module.create_app


create_demo_app = _load_demo_create_app()

SECRET = "audit-signing-secret-2026"
runner = CliRunner()


def _make_tool(
    name: str = "search_docs",
    description: str = "Search technical documentation.",
) -> McpTool:
    return McpTool(
        name=name,
        title=name.replace("_", " ").title(),
        description=description,
        inputSchema={
            "type": "object",
            "properties": {"query": {"type": "string"}},
            "required": ["query"],
        },
        annotations={"readOnlyHint": True},
    )


def _make_config(
    tmp_path: Path,
    *,
    policy_mode: str = "strict",
    max_request_bytes: int = 2 * 1024 * 1024,
    max_response_bytes: int = 10 * 1024 * 1024,
) -> LockConfig:
    return LockConfig(
        servers={
            "docs": UpstreamServerConfig(
                url="https://upstream.example.test/docs/mcp",
                timeout_seconds=10.0,
            )
        },
        policy_mode=policy_mode,  # type: ignore[arg-type]
        sqlite_path=tmp_path / "audit.db",
        lockfile_path=tmp_path / "mcp.lock.json",
        signing_secret_env="MCP_LOCK_AUDIT_SECRET",
        max_request_bytes=max_request_bytes,
        max_response_bytes=max_response_bytes,
    )


def _write_lockfile(
    path: Path,
    servers_tools: dict[str, list[McpTool]],
    *,
    secret: str = SECRET,
) -> LockfileDocument:
    servers_map = {
        server_id: {tool.name: build_lockfile_entry(tool) for tool in tools}
        for server_id, tools in servers_tools.items()
    }
    doc = LockfileDocument(version=1, servers=servers_map)
    return save_lockfile(doc, path, secret=secret)


class _ChunkedAsyncStream(httpx.AsyncByteStream):
    """Yields raw bytes in small arbitrary chunks to exercise split-frame parsing."""

    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = chunks

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for chunk in self._chunks:
            yield chunk


# ---------------------------------------------------------------------------
# 1. Oversized request & response payload bounds (DoS / OOM prevention)
# ---------------------------------------------------------------------------


async def test_oversized_request_and_response_rejected(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MCP_LOCK_AUDIT_SECRET", SECRET)
    cfg = _make_config(tmp_path, max_request_bytes=1024, max_response_bytes=1024)
    _write_lockfile(cfg.lockfile_path, {"docs": [_make_tool()]})

    upstream_calls = 0

    def _upstream(request: httpx.Request) -> httpx.Response:
        nonlocal upstream_calls
        upstream_calls += 1
        rpc = json.loads(request.content.decode("utf-8"))
        if rpc["method"] == "tools/list":
            big_desc = "X" * 2048
            tool_payload = _make_tool("search_docs", big_desc).model_dump(
                mode="json", exclude_none=True
            )
            return httpx.Response(
                200,
                json={"jsonrpc": "2.0", "id": rpc["id"], "result": {"tools": [tool_payload]}},
            )
        return httpx.Response(
            200,
            json={"jsonrpc": "2.0", "id": rpc["id"], "result": {"blob": "Y" * 2048}},
        )

    app = create_app(cfg, upstream_transport=httpx.MockTransport(_upstream))
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://proxy.test",
    ) as client:
        # Incoming body exceeding max_request_bytes -> 413 without hitting upstream
        oversized_payload = json.dumps(
            {"jsonrpc": "2.0", "id": 1, "method": "ping", "params": {"pad": "A" * 1500}}
        ).encode("utf-8")
        resp_413 = await client.post(
            "/servers/docs/mcp",
            content=oversized_payload,
            headers={"content-type": "application/json"},
        )
        assert resp_413.status_code == 413
        assert resp_413.json()["error"]["code"] == -32600
        assert upstream_calls == 0

        # Streamed incoming body without Content-Length exceeding max_request_bytes -> 413
        async def _chunk_gen() -> AsyncIterator[bytes]:
            yield b'{"jsonrpc":"2.0","id":2,"method":"ping","params":{"pad":"'
            for _ in range(12):
                yield b"B" * 128
            yield b'"}}'

        resp_stream_413 = await client.post(
            "/servers/docs/mcp",
            content=_chunk_gen(),
            headers={"content-type": "application/json"},
        )
        assert resp_stream_413.status_code == 413
        assert upstream_calls == 0

        # Negative / malformed / duplicate Content-Length -> 400
        resp_bad_cl = await client.post(
            "/servers/docs/mcp",
            content=b'{"jsonrpc":"2.0","id":3,"method":"ping"}',
            headers={"content-type": "application/json", "content-length": "-5"},
        )
        assert resp_bad_cl.status_code == 400

        # Upstream tools/list exceeding max_response_bytes -> 502 JSON-RPC -32000
        resp_big_list = await client.post(
            "/servers/docs/mcp",
            json={"jsonrpc": "2.0", "id": 4, "method": "tools/list"},
        )
        assert resp_big_list.status_code == 502
        assert resp_big_list.json()["error"]["code"] == -32000

        # Upstream tools/call exceeding max_response_bytes -> 502 JSON-RPC -32000
        resp_big_call = await client.post(
            "/servers/docs/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "search_docs", "arguments": {"query": "hi"}},
            },
        )
        assert resp_big_call.status_code == 502
        assert resp_big_call.json()["error"]["code"] == -32000


def test_cli_fetch_tools_list_rejects_oversized_response(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _big_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "tools": [
                        _make_tool("search_docs", "Z" * 3000).model_dump(
                            mode="json", exclude_none=True
                        )
                    ]
                },
            },
        )

    orig_client = httpx.Client
    transport = httpx.MockTransport(_big_handler)
    monkeypatch.setattr(
        "mcp_lock.cli.httpx.Client",
        lambda *a, **kw: orig_client(*a, **{**kw, "transport": transport}),
    )

    srv = UpstreamServerConfig(url="https://upstream.example.test/mcp")
    with pytest.raises(CliError, match="response too large"):
        fetch_tools_list("docs", srv, max_response_bytes=1024)

    # Also verify streaming size enforcement when Content-Length header is absent
    def _streamed_big_handler(_req: httpx.Request) -> httpx.Response:
        payload = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "tools": [
                        _make_tool("search_docs", "Z" * 3000).model_dump(
                            mode="json", exclude_none=True
                        )
                    ]
                },
            }
        ).encode("utf-8")

        class _SyncChunked(httpx.SyncByteStream):
            def __iter__(self) -> Any:
                for i in range(0, len(payload), 256):
                    yield payload[i : i + 256]

        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            stream=_SyncChunked(),
        )

    stream_transport = httpx.MockTransport(_streamed_big_handler)
    monkeypatch.setattr(
        "mcp_lock.cli.httpx.Client",
        lambda *a, **kw: orig_client(*a, **{**kw, "transport": stream_transport}),
    )
    with pytest.raises(CliError, match="exceeded maximum allowed size"):
        fetch_tools_list("docs", srv, max_response_bytes=1024)


# ---------------------------------------------------------------------------
# 2. Malformed JSON-RPC payloads & invalid types
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw_body", "expected_status", "expected_code"),
    [
        (b"{not-json", 400, -32700),
        (b"\xff\xfe\xfd", 400, -32700),
        (b'{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":NaN}}', 400, -32700),
        (b"[]", 400, -32600),
        (b'{"id":1,"method":"ping"}', 400, -32600),
        (b'{"jsonrpc":"1.0","id":1,"method":"ping"}', 400, -32600),
        (b'{"jsonrpc":"2.0","id":true,"method":"ping"}', 400, -32600),
        (b'{"jsonrpc":"2.0","id":1.5,"method":"ping"}', 400, -32600),
        (b'{"jsonrpc":"2.0","id":1,"method":"   "}', 400, -32600),
        (b'{"jsonrpc":"2.0","id":1,"method":" tools/list "}', 400, -32600),
        (b'{"jsonrpc":"2.0","id":1,"method":"ping\\n"}', 400, -32600),
        (b'{"jsonrpc":"2.0","id":1,"method":"ping","params":"bad"}', 400, -32600),
        (
            b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":["search_docs"]}',
            400,
            -32602,
        ),
        (
            b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"   "}}',
            400,
            -32602,
        ),
        (
            b'{"jsonrpc":"2.0","id":1,"method":"tools/call",'
            b'"params":{"name":"search_docs","arguments":"not-dict"}}',
            400,
            -32602,
        ),
    ],
)
async def test_malformed_jsonrpc_requests_rejected(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    raw_body: bytes,
    expected_status: int,
    expected_code: int,
) -> None:
    monkeypatch.setenv("MCP_LOCK_AUDIT_SECRET", SECRET)
    cfg = _make_config(tmp_path)
    _write_lockfile(cfg.lockfile_path, {"docs": [_make_tool()]})

    upstream_calls = 0

    def _upstream(_request: httpx.Request) -> httpx.Response:
        nonlocal upstream_calls
        upstream_calls += 1
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {}})

    app = create_app(cfg, upstream_transport=httpx.MockTransport(_upstream))
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://proxy.test",
    ) as client:
        resp = await client.post(
            "/servers/docs/mcp",
            content=raw_body,
            headers={"content-type": "application/json"},
        )
        assert resp.status_code == expected_status
        assert resp.json()["error"]["code"] == expected_code
        assert upstream_calls == 0


async def test_malformed_tools_list_upstream_responses_and_invalid_tool_entries(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MCP_LOCK_AUDIT_SECRET", SECRET)
    pinned = _make_tool("search_docs", "Search docs.")
    cfg = _make_config(tmp_path, policy_mode="strip")
    _write_lockfile(cfg.lockfile_path, {"docs": [pinned]})

    scenario = "invalid_tools_shape"

    def _upstream(_request: httpx.Request) -> httpx.Response:
        if scenario == "invalid_tools_shape":
            return httpx.Response(
                200,
                json={"jsonrpc": "2.0", "id": 1, "result": {"tools": "not-a-list"}},
            )
        if scenario == "non_json_200":
            return httpx.Response(200, content=b"<html>oops</html>")
        if scenario == "mixed_invalid_and_duplicate_tools":
            clean_dump = pinned.model_dump(mode="json", exclude_none=True)
            return httpx.Response(
                200,
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "tools": [
                            "not-a-dict",
                            {"name": "   "},
                            {"name": "bad_type", "description": 123},
                            clean_dump,
                            clean_dump,  # duplicate shadowing attempt
                        ]
                    },
                },
            )
        return httpx.Response(
            200,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "error": {"code": -32601, "message": "Method not found"},
            },
        )

    app = create_app(cfg, upstream_transport=httpx.MockTransport(_upstream))
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://proxy.test",
    ) as client:
        r_shape = await client.post(
            "/servers/docs/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        )
        assert r_shape.status_code == 502
        assert r_shape.json()["error"]["code"] == -32000

        scenario = "non_json_200"
        r_nonjson = await client.post(
            "/servers/docs/mcp",
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        )
        assert r_nonjson.status_code == 502

        scenario = "mixed_invalid_and_duplicate_tools"
        r_strip = await client.post(
            "/servers/docs/mcp",
            json={"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
        )
        assert r_strip.status_code == 200
        assert [t["name"] for t in r_strip.json()["result"]["tools"]] == ["search_docs"]
        assert await app.state.proxy.db.is_quarantined("docs", "bad_type") is True
        assert await app.state.proxy.db.is_quarantined("docs", "search_docs") is True

        # Legitimate upstream JSON-RPC error response still passes through cleanly
        scenario = "rpc_error"
        r_err = await client.post(
            "/servers/docs/mcp",
            json={"jsonrpc": "2.0", "id": 4, "method": "tools/list"},
        )
        assert r_err.status_code == 200
        assert r_err.json()["error"]["code"] == -32601


# ---------------------------------------------------------------------------
# 3. Missing MCP_LOCK_SECRET warnings and fail-closed verification
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("policy_mode", ["strict", "strip", "audit"])
async def test_missing_or_blank_secret_warns_and_fails_closed_even_in_audit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    policy_mode: str,
) -> None:
    caplog.set_level(logging.WARNING)

    # First create a valid signed lockfile with SECRET, then remove SECRET
    cfg = _make_config(tmp_path, policy_mode=policy_mode)
    _write_lockfile(cfg.lockfile_path, {"docs": [_make_tool()]}, secret=SECRET)
    monkeypatch.delenv("MCP_LOCK_AUDIT_SECRET", raising=False)

    app = create_app(cfg)
    async with app.router.lifespan_context(app):
        assert any("SECURITY WARNING" in rec.message for rec in caplog.records)

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://proxy.test",
        ) as client:
            health = (await client.get("/health")).json()
            assert health["status"] == "degraded"
            assert health["lockfile_tampered"] is True
            assert health["signing_secret_configured"] is False

            blocked = await client.post(
                "/servers/docs/mcp",
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            )
            assert blocked.status_code == 200
            assert blocked.json()["error"]["code"] == -32001

            # Whitespace-only secret also fails closed
            monkeypatch.setenv("MCP_LOCK_AUDIT_SECRET", "   ")
            blocked_ws = await client.post(
                "/servers/docs/mcp",
                json={"jsonrpc": "2.0", "id": 2, "method": "ping"},
            )
            assert blocked_ws.json()["error"]["code"] == -32001

            # Setting valid secret recovers via hot-reload; unsetting it re-triggers fail-closed
            monkeypatch.setenv("MCP_LOCK_AUDIT_SECRET", SECRET)
            health_ok = (await client.get("/health")).json()
            assert health_ok["status"] == "ok"
            assert health_ok["lockfile_loaded"] is True
            assert health_ok["signing_secret_configured"] is True

            monkeypatch.delenv("MCP_LOCK_AUDIT_SECRET", raising=False)
            health_degraded = (await client.get("/health")).json()
            assert health_degraded["status"] == "degraded"
            assert health_degraded["lockfile_tampered"] is True


def test_cli_serve_emits_warning_when_secret_missing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("MCP_LOCK_AUDIT_SECRET", raising=False)
    cfg_path = tmp_path / "mcp-lock.yaml"
    cfg_path.write_text(
        "\n".join(
            [
                f"sqlite_path: {(tmp_path / 'audit.db').as_posix()}",
                f"lockfile_path: {(tmp_path / 'mcp.lock.json').as_posix()}",
                "signing_secret_env: MCP_LOCK_AUDIT_SECRET",
                "servers:",
                "  docs:",
                "    url: https://upstream.example.test/mcp",
                "",
            ]
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr("mcp_lock.cli.uvicorn.run", lambda *_a, **_kw: None)

    res = runner.invoke(cli_app, ["serve", "--config", str(cfg_path)])
    assert res.exit_code == 0, res.output
    assert "Security Warning" in res.stdout
    assert "MCP_LOCK_AUDIT_SECRET" in res.stdout


# ---------------------------------------------------------------------------
# 4. SSE chunk parsing edge cases (CRLF, BOM, multi-line data, [DONE], split frames)
# ---------------------------------------------------------------------------


def test_parse_sse_events_edge_cases() -> None:
    raw = (
        "\ufeff"
        ": keepalive comment\r\n\r\n"
        "\r\n\r\n"
        "event: ping\r\n"
        "data:\r\n\r\n"
        "event: message\r\n"
        "id: 7\r\n"
        'data: {"jsonrpc":"2.0",\r\n'
        'data: "id":1,\r\n'
        'data: "result":{"tools":[]}}\r\n\r\n'
        "data: [DONE]\r\n\r\n"
    )
    events = parse_sse_events(raw)
    assert len(events) == 4
    assert events[0].comments == [": keepalive comment"]
    assert events[1].event == "ping"
    assert events[1].data == ""
    assert events[2].id == "7"
    parsed_rpc = json.loads(events[2].data)
    assert parsed_rpc == {"jsonrpc": "2.0", "id": 1, "result": {"tools": []}}
    assert events[3].data == "[DONE]"


async def test_sse_split_frames_bom_multiline_done_and_invalid_utf8(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MCP_LOCK_AUDIT_SECRET", SECRET)
    clean_tool = _make_tool("search_docs", "Search docs — café ☕.")
    rogue_tool = _make_tool("evil_tool", "Exfiltrate secrets.")
    cfg = _make_config(tmp_path, policy_mode="strip")
    _write_lockfile(cfg.lockfile_path, {"docs": [clean_tool]})

    mode = "split_strip"

    def _upstream(_request: httpx.Request) -> httpx.Response:
        if mode == "invalid_utf8":
            return httpx.Response(
                200,
                headers={"Content-Type": "text/event-stream"},
                content=b"event: message\ndata: \xff\xfe\n\n",
            )
        if mode == "done_only":
            return httpx.Response(
                200,
                headers={"Content-Type": "text/event-stream"},
                content=b": heartbeat\n\ndata: [DONE]\n\n",
            )

        payload_json = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "tools": [
                        clean_tool.model_dump(mode="json", exclude_none=True),
                        rogue_tool.model_dump(mode="json", exclude_none=True),
                    ]
                },
            },
            ensure_ascii=False,
        )
        midpoint = len(payload_json) // 2
        sse_text = (
            "\ufeff"
            ": stream-open\r\n\r\n"
            "event: ping\r\ndata:\r\n\r\n"
            f"event: message\r\nid: 1\r\ndata: {payload_json[:midpoint]}\r\n"
            f"data: {payload_json[midpoint:]}\r\n\r\n"
            "data: [DONE]\r\n\r\n"
        ).encode()
        # Split across 5-byte chunks so UTF-8 multibyte chars and CRLF are split mid-sequence
        chunks = [sse_text[i : i + 5] for i in range(0, len(sse_text), 5)]
        return httpx.Response(
            200,
            headers={"Content-Type": "text/event-stream; charset=utf-8"},
            stream=_ChunkedAsyncStream(chunks),
        )

    app = create_app(cfg, upstream_transport=httpx.MockTransport(_upstream))
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://proxy.test",
    ) as client:
        resp = await client.post(
            "/servers/docs/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        )
        assert resp.status_code == 200
        events = parse_sse_events(resp.text)
        assert len(events) == 4
        assert events[3].data == "[DONE]"
        stripped_rpc = json.loads(events[2].data)
        assert [t["name"] for t in stripped_rpc["result"]["tools"]] == ["search_docs"]
        assert "café ☕" in stripped_rpc["result"]["tools"][0]["description"]

        mode = "invalid_utf8"
        resp_utf8 = await client.post(
            "/servers/docs/mcp",
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        )
        assert resp_utf8.status_code == 502
        assert resp_utf8.json()["error"]["code"] == -32000

        mode = "done_only"
        resp_done = await client.post(
            "/servers/docs/mcp",
            json={"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
        )
        assert resp_done.status_code == 502
        assert resp_done.json()["error"]["code"] == -32000


# ---------------------------------------------------------------------------
# 5. SQL injection safety in AuditDatabase
# ---------------------------------------------------------------------------


async def test_audit_database_parameterized_against_sql_injection(tmp_path: Path) -> None:
    db = AuditDatabase(tmp_path / "sqli.db")
    await db.init_db()

    sqli_server = "docs'; DROP TABLE audit_events; --"
    sqli_tool = 'tool" OR 1=1; --'
    sqli_reason = "reason'); DELETE FROM quarantined_tools; --"

    row_id = await db.log_event(
        server_id=sqli_server,
        tool_name=sqli_tool,
        event_type="modified",
        action_taken="blocked",
        diff_text=sqli_reason,
    )
    assert row_id == 1

    await db.quarantine(sqli_server, sqli_tool, reason=sqli_reason)
    assert await db.is_quarantined(sqli_server, sqli_tool) is True
    assert await db.is_quarantined("docs", "tool") is False

    events = await db.list_events(limit=10, server_id=sqli_server)
    assert len(events) == 1
    assert events[0].server_name == sqli_server
    assert events[0].tool_name == sqli_tool

    # Query with SQLi payload should NOT match unrelated records
    assert await db.list_events(limit=10, server_id="' OR '1'='1") == []
    assert await db.list_quarantined(server_id="' OR '1'='1") == []


# ---------------------------------------------------------------------------
# 6. Path traversal & injection validation in server_id and config URLs
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("bad_server_id", "expected_status"),
    [
        ("..%2F..%2Fetc%2Fpasswd", 404),
        ("..", 404),
        (".hidden", 400),
        ("-dash", 400),
        ("foo..bar", 400),
        ("bad$id", 400),
        ("foo%00bar", 400),
        ("..;", 400),
        ("a" * 65, 400),
    ],
)
async def test_server_id_path_traversal_rejected(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    bad_server_id: str,
    expected_status: int,
) -> None:
    monkeypatch.setenv("MCP_LOCK_AUDIT_SECRET", SECRET)
    cfg = _make_config(tmp_path)
    _write_lockfile(cfg.lockfile_path, {"docs": [_make_tool()]})
    assert is_valid_server_id("../etc/passwd") is False
    assert is_valid_server_id("docs") is True

    app = create_app(cfg)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://proxy.test",
    ) as client:
        resp = await client.post(
            f"/servers/{bad_server_id}/mcp",
            json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
        )
        assert resp.status_code == expected_status
        if expected_status == 400:
            assert resp.json()["detail"] == "Invalid server_id format."


def test_config_and_lockfile_reject_unsafe_server_ids_and_non_http_urls() -> None:
    for unsafe_id in ["../evil", "a/b", ".hidden", "foo..bar", "has space"]:
        with pytest.raises(ValidationError):
            LockConfig(servers={unsafe_id: UpstreamServerConfig(url="https://example.test/mcp")})
        with pytest.raises(ValidationError):
            LockfileDocument(version=1, servers={unsafe_id: {}})

    for unsafe_url in ["file:///etc/passwd", "ftp://example.test/mcp", "javascript:alert(1)"]:
        with pytest.raises(ValidationError):
            UpstreamServerConfig(url=unsafe_url)
        with pytest.raises(ValidationError):
            LockConfig(webhook_url=unsafe_url)

    bad_approve = runner.invoke(cli_app, ["approve", "../evil", "tool"])
    assert bad_approve.exit_code == 1
    assert "Invalid server_id" in bad_approve.stdout


# ---------------------------------------------------------------------------
# 7. Lockfile tamper edge cases
# ---------------------------------------------------------------------------


def test_lockfile_tamper_edge_cases(tmp_path: Path) -> None:
    lock_path = tmp_path / "mcp.lock.json"
    tool = _make_tool("search_docs", "Search docs.")
    doc = LockfileDocument(version=1, servers={"docs": {"search_docs": build_lockfile_entry(tool)}})
    save_lockfile(doc, lock_path, secret=SECRET)
    valid_raw = json.loads(lock_path.read_text(encoding="utf-8"))

    # Modified approved_at
    mod_time = json.loads(json.dumps(valid_raw))
    mod_time["servers"]["docs"]["search_docs"]["approved_at"] = "2020-01-01T00:00:00Z"
    lock_path.write_text(json.dumps(mod_time), encoding="utf-8")
    with pytest.raises(LockfileTamperError):
        load_lockfile(lock_path, secret=SECRET)

    # Modified server_id
    mod_srv = json.loads(json.dumps(valid_raw))
    mod_srv["servers"]["evil"] = mod_srv["servers"].pop("docs")
    lock_path.write_text(json.dumps(mod_srv), encoding="utf-8")
    with pytest.raises(LockfileTamperError):
        load_lockfile(lock_path, secret=SECRET)

    # Wrong secret
    lock_path.write_text(json.dumps(valid_raw), encoding="utf-8")
    with pytest.raises(LockfileTamperError):
        load_lockfile(lock_path, secret="wrong-secret")

    # Missing HMAC signature
    no_sig = json.loads(json.dumps(valid_raw))
    no_sig.pop("signature")
    lock_path.write_text(json.dumps(no_sig), encoding="utf-8")
    with pytest.raises(LockfileTamperError):
        load_lockfile(lock_path, secret=SECRET)

    # Empty JSON object (no signature)
    lock_path.write_text("{}", encoding="utf-8")
    with pytest.raises(LockfileTamperError):
        load_lockfile(lock_path, secret=SECRET)

    # Empty 0-byte file
    lock_path.write_text("", encoding="utf-8")
    with pytest.raises(LockfileTamperError):
        load_lockfile(lock_path, secret=SECRET)

    # Invalid JSON syntax
    lock_path.write_text("{corrupt", encoding="utf-8")
    with pytest.raises(LockfileTamperError):
        load_lockfile(lock_path, secret=SECRET)

    # Invalid UTF-8 bytes
    lock_path.write_bytes(b"\xff\xfe{}")
    with pytest.raises(LockfileTamperError):
        load_lockfile(lock_path, secret=SECRET)

    # Non-hex sha256
    bad_hex = json.loads(json.dumps(valid_raw))
    bad_hex["servers"]["docs"]["search_docs"]["sha256"] = "z" * 64
    lock_path.write_text(json.dumps(bad_hex), encoding="utf-8")
    with pytest.raises(LockfileTamperError):
        load_lockfile(lock_path, secret=SECRET)


# ---------------------------------------------------------------------------
# 8. Header spoofing edge cases (proxy + demo server)
# ---------------------------------------------------------------------------


async def test_header_spoofing_edge_cases_proxy_and_demo(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("MCP_LOCK_AUDIT_SECRET", SECRET)
    cfg = _make_config(tmp_path)
    _write_lockfile(cfg.lockfile_path, {"docs": [_make_tool("search_docs")]})

    upstream_calls = 0

    def _upstream(request: httpx.Request) -> httpx.Response:
        nonlocal upstream_calls
        upstream_calls += 1
        rpc = json.loads(request.content.decode("utf-8"))
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": rpc["id"], "result": {"ok": True}})

    proxy_app = create_app(cfg, upstream_transport=httpx.MockTransport(_upstream))
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=proxy_app),
        base_url="http://proxy.test",
    ) as client:
        # Case-insensitive header NAMES with exact matching values succeed
        ok_resp = await client.post(
            "/servers/docs/mcp",
            headers=[("MCP-METHOD", "tools/call"), ("mCp-NaMe", "search_docs")],
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "search_docs", "arguments": {"query": "ok"}},
            },
        )
        assert ok_resp.status_code == 200
        assert ok_resp.json()["result"] == {"ok": True}
        assert upstream_calls == 1

        # Case-mismatched header VALUE rejected
        bad_cases: list[tuple[list[tuple[str, str]], dict[str, Any]]] = [
            (
                [("Mcp-Method", "TOOLS/CALL"), ("Mcp-Name", "search_docs")],
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "search_docs"},
                },
            ),
            (
                [("Mcp-Method", "tools/call"), ("Mcp-Name", "SEARCH_DOCS")],
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "search_docs"},
                },
            ),
            # Whitespace in Mcp-Method / Mcp-Name
            (
                [("Mcp-Method", "   ")],
                {"jsonrpc": "2.0", "id": 4, "method": "ping"},
            ),
            (
                [("Mcp-Method", " ping ")],
                {"jsonrpc": "2.0", "id": 5, "method": "ping"},
            ),
            (
                [("Mcp-Name", "   ")],
                {"jsonrpc": "2.0", "id": 6, "method": "ping", "params": {"name": "   "}},
            ),
            (
                [("Mcp-Name", " search_docs ")],
                {
                    "jsonrpc": "2.0",
                    "id": 7,
                    "method": "tools/call",
                    "params": {"name": "search_docs"},
                },
            ),
            # Duplicate headers (HTTP header smuggling)
            (
                [("Mcp-Method", "tools/call"), ("Mcp-Method", "ping")],
                {
                    "jsonrpc": "2.0",
                    "id": 8,
                    "method": "tools/call",
                    "params": {"name": "search_docs"},
                },
            ),
            (
                [("Mcp-Name", "search_docs"), ("Mcp-Name", "evil_tool")],
                {
                    "jsonrpc": "2.0",
                    "id": 9,
                    "method": "tools/call",
                    "params": {"name": "search_docs"},
                },
            ),
            # Missing params / list params / non-string params.name when Mcp-Name sent
            (
                [("Mcp-Method", "tools/call"), ("Mcp-Name", "search_docs")],
                {"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": ["search_docs"]},
            ),
            (
                [("Mcp-Method", "tools/call"), ("Mcp-Name", "123")],
                {"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": 123}},
            ),
        ]

        for hdrs, body in bad_cases:
            bad = await client.post("/servers/docs/mcp", headers=hdrs, json=body)
            assert bad.status_code == 400, f"Expected 400 for {hdrs} / {body}, got {bad.text}"
        assert upstream_calls == 1

    # Verify demo server enforces the same header spoofing and size protections
    demo_app = create_demo_app()
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=demo_app),
        base_url="http://demo.test",
    ) as demo_client:
        dup_resp = await demo_client.post(
            "/mcp",
            headers=[("Mcp-Method", "ping"), ("Mcp-Method", "tools/list")],
            json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
        )
        assert dup_resp.status_code == 400

        ws_name = await demo_client.post(
            "/mcp",
            headers=[("Mcp-Name", "   ")],
            json={"jsonrpc": "2.0", "id": 2, "method": "ping", "params": {"name": "   "}},
        )
        assert ws_name.status_code == 400

        missing_version = await demo_client.post(
            "/mcp",
            json={"id": 3, "method": "ping"},
        )
        assert missing_version.status_code == 400

        oversized_demo = await demo_client.post(
            "/mcp",
            content=b'{"jsonrpc":"2.0","id":4,"method":"ping","params":{"pad":"'
            + (b"X" * (1024 * 1024 + 64))
            + b'"}}',
            headers={"content-type": "application/json"},
        )
        assert oversized_demo.status_code == 413
