"""Stateless Streamable HTTP MCP reverse proxy with cryptographic tool pinning."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from weakref import WeakKeyDictionary

import httpx
from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import ValidationError

from mcp_lock.alerts import WebhookAlerter
from mcp_lock.canonical import diff_tool_snapshots, hash_tool
from mcp_lock.config import LockConfig, PolicyMode, UpstreamServerConfig, load_config
from mcp_lock.db import AuditDatabase
from mcp_lock.lockfile import MAX_LOCKFILE_BYTES, LockfileTamperError, verify_lockfile
from mcp_lock.models import (
    DriftEvent,
    DriftEventType,
    JsonRpcError,
    JsonRpcRequest,
    JsonRpcResponse,
    LockfileDocument,
    LockfileEntry,
    PolicyAction,
    is_valid_server_id,
)

logger = logging.getLogger(__name__)

JSONRPC_SECURITY_ERROR_CODE = -32001
JSONRPC_PARSE_ERROR_CODE = -32700
JSONRPC_INVALID_REQUEST_CODE = -32600
JSONRPC_INVALID_PARAMS_CODE = -32602
JSONRPC_SERVER_ERROR_CODE = -32000

_HOP_BY_HOP_HEADERS = frozenset(
    {
        "connection",
        "content-encoding",
        "content-length",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
        "content-type",
    }
)

_FORWARDED_REQUEST_HEADERS = (
    "accept",
    "mcp-method",
    "mcp-name",
    "mcp-session-id",
    "mcp-protocol-version",
    "last-event-id",
)


@dataclass
class SseEvent:
    """Parsed Server-Sent Events block preserving metadata, comments, and data lines."""

    comments: list[str] = field(default_factory=list)
    event: str | None = None
    id: str | None = None
    retry: str | None = None
    data_lines: list[str] = field(default_factory=list)
    other_lines: list[str] = field(default_factory=list)

    @property
    def data(self) -> str:
        """Return joined SSE payload data."""
        return "\n".join(self.data_lines)

    def has_content(self) -> bool:
        """Return True if this block contains any SSE fields or comments."""
        return bool(
            self.comments
            or self.event is not None
            or self.id is not None
            or self.retry is not None
            or self.data_lines
            or self.other_lines
        )


def parse_sse_events(raw_text: str) -> list[SseEvent]:
    """Parse an SSE stream string into discrete SseEvent blocks."""
    if raw_text.startswith("\ufeff"):
        raw_text = raw_text[1:]
    normalized = raw_text.replace("\r\n", "\n").replace("\r", "\n")
    events: list[SseEvent] = []
    current = SseEvent()

    for line in normalized.split("\n"):
        if line == "":
            if current.has_content():
                events.append(current)
                current = SseEvent()
            continue

        if line.startswith(":"):
            current.comments.append(line)
            continue

        field_name, sep, value = line.partition(":")
        if sep and value.startswith(" "):
            value = value[1:]

        if field_name == "data":
            current.data_lines.append(value)
        elif field_name == "event":
            current.event = value
        elif field_name == "id":
            current.id = value
        elif field_name == "retry":
            current.retry = value
        else:
            current.other_lines.append(line)

    if current.has_content():
        events.append(current)

    return events


def render_sse_events(events: list[SseEvent]) -> str:
    """Serialize SseEvent blocks back into valid text/event-stream format."""
    blocks: list[str] = []
    for item in events:
        lines: list[str] = []
        lines.extend(item.comments)
        if item.event is not None:
            lines.append(f"event: {item.event}")
        if item.id is not None:
            lines.append(f"id: {item.id}")
        if item.retry is not None:
            lines.append(f"retry: {item.retry}")
        lines.extend(item.other_lines)
        for data_line in item.data_lines:
            lines.append(f"data: {data_line}")
        if lines:
            blocks.append("\n".join(lines) + "\n\n")
    return "".join(blocks)


@dataclass
class _DriftFinding:
    """Internal representation of a single compromised or unpinned tool in tools/list."""

    tool_name: str
    event_type: DriftEventType
    expected_sha256: str | None
    actual_sha256: str | None
    diff: str


class _PayloadTooLargeError(Exception):
    """Raised when an incoming request or upstream response exceeds configured limits."""


def _reject_json_constant(value: str) -> Any:
    raise ValueError(f"Non-standard JSON constant {value!r} is not permitted.")


def _strict_json_loads(raw_text: str) -> Any:
    return json.loads(raw_text, parse_constant=_reject_json_constant)


def _safe_rpc_id(raw_id: Any) -> str | int | None:
    if isinstance(raw_id, str):
        return raw_id
    if isinstance(raw_id, int) and not isinstance(raw_id, bool):
        return raw_id
    return None


def _effective_port(scheme: str, port: int | None) -> int:
    if port is not None:
        return port
    return 443 if scheme == "https" else 80


def is_allowed_origin(origin: str, allowed_origins: list[str]) -> bool:
    """Validate an HTTP Origin header against configured hostnames or exact origin URLs."""
    if not origin or origin.lower() == "null":
        return False
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in origin):
        return False

    try:
        parsed = urlsplit(origin)
        in_port = parsed.port
    except ValueError:
        return False

    in_scheme = parsed.scheme.lower()
    in_host = (parsed.hostname or "").lower()
    if (
        in_scheme not in ("http", "https")
        or not parsed.netloc
        or not in_host
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
    ):
        return False

    if "*" in allowed_origins:
        return True

    in_effective_port = _effective_port(in_scheme, in_port)

    for allowed in allowed_origins:
        if "://" in allowed:
            try:
                ep = urlsplit(allowed)
                ep_port = ep.port
            except ValueError:
                continue
            ep_scheme = ep.scheme.lower()
            ep_host = (ep.hostname or "").lower()
            if (
                ep_scheme == in_scheme
                and ep_host == in_host
                and _effective_port(ep_scheme, ep_port) == in_effective_port
            ):
                return True
            continue

        if ":" in allowed and not allowed.startswith("[") and allowed.count(":") == 1:
            host_part, _, port_str = allowed.partition(":")
            try:
                expected_port = int(port_str)
            except ValueError:
                continue
            if in_host == host_part.lower() and in_effective_port == expected_port:
                return True
            continue

        normalized_host = allowed.strip("[]").lower()
        if in_host == normalized_host:
            return True

    return False


async def _read_bounded_request_body(request: Request, max_bytes: int) -> bytes:
    """Read an incoming HTTP request body with Content-Length and streaming size enforcement."""
    content_lengths = request.headers.getlist("content-length")
    if len(content_lengths) > 1:
        raise ValueError("Invalid Request: duplicate Content-Length headers are not permitted.")
    if len(content_lengths) == 1:
        raw_len = content_lengths[0].strip()
        try:
            declared_len = int(raw_len)
        except ValueError as exc:
            raise ValueError(f"Invalid Request: malformed Content-Length {raw_len!r}.") from exc
        if declared_len < 0:
            raise ValueError(f"Invalid Request: negative Content-Length {declared_len}.")
        if declared_len > max_bytes:
            raise _PayloadTooLargeError(
                f"Request payload too large ({declared_len} bytes exceeds {max_bytes} byte limit)."
            )

    buf = bytearray()
    async for chunk in request.stream():
        if not chunk:
            continue
        buf.extend(chunk)
        if len(buf) > max_bytes:
            raise _PayloadTooLargeError(
                f"Request payload exceeded maximum allowed size ({max_bytes} bytes)."
            )
    return bytes(buf)


async def _read_bounded_response(upstream_resp: httpx.Response, max_bytes: int) -> bytes:
    """Read a buffered upstream response body while enforcing max_bytes."""
    raw_len = upstream_resp.headers.get("content-length")
    if raw_len is not None:
        try:
            declared_len = int(raw_len.strip())
        except ValueError:
            declared_len = -1
        if declared_len > max_bytes:
            raise _PayloadTooLargeError(
                f"Upstream response too large ({declared_len} bytes exceeds "
                f"{max_bytes} byte limit)."
            )

    buf = bytearray()
    async for chunk in upstream_resp.aiter_bytes():
        if not chunk:
            continue
        buf.extend(chunk)
        if len(buf) > max_bytes:
            raise _PayloadTooLargeError(
                f"Upstream response exceeded maximum allowed size ({max_bytes} bytes)."
            )
    return bytes(buf)


def _jsonrpc_error_response(
    request_id: str | int | None,
    code: int,
    message: str,
    *,
    data: Any = None,
    status_code: int = 200,
) -> JSONResponse:
    rpc_error = JsonRpcError(code=code, message=message, data=data)
    rpc_resp = JsonRpcResponse(id=request_id, error=rpc_error)
    body = rpc_resp.model_dump(mode="json", exclude_none=True)
    if "id" not in body:
        body["id"] = None
    return JSONResponse(content=body, status_code=status_code)


def _policy_to_action(policy_mode: PolicyMode) -> PolicyAction:
    if policy_mode == "strict":
        return "blocked"
    if policy_mode == "strip":
        return "stripped"
    return "audited"


def _filter_response_headers(headers: httpx.Headers) -> dict[str, str]:
    return {key: value for key, value in headers.items() if key.lower() not in _HOP_BY_HOP_HEADERS}


def _build_upstream_headers(
    incoming_headers: Any,
    server_cfg: UpstreamServerConfig,
) -> dict[str, str]:
    forwarded: dict[str, str] = {"content-type": "application/json"}
    for header_name in _FORWARDED_REQUEST_HEADERS:
        val = incoming_headers.get(header_name)
        if val is not None:
            forwarded[header_name] = val
    forwarded.setdefault("accept", "application/json, text/event-stream")
    for key, value in server_cfg.headers.items():
        forwarded[key] = value
    return forwarded


class ProxyState:
    """Runtime state holding config, SQLite DB, webhook alerter, and verified lockfile."""

    def __init__(
        self,
        config: LockConfig,
        *,
        db: AuditDatabase | None = None,
        upstream_client: httpx.AsyncClient | None = None,
        upstream_transport: httpx.AsyncBaseTransport | None = None,
        webhook_client: httpx.AsyncClient | None = None,
        webhook_transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.config = config
        self.db = db if db is not None else AuditDatabase(config.sqlite_path)
        self.alerter = WebhookAlerter(
            config.webhook_url,
            client=webhook_client,
            transport=webhook_transport,
        )
        self.external_upstream_client = upstream_client
        self.upstream_transport = upstream_transport
        self.managed_upstream_client: httpx.AsyncClient | None = None
        self.managed_client_loop: asyncio.AbstractEventLoop | None = None

        self.lockfile: LockfileDocument | None = None
        self.lockfile_tampered: bool = False
        self.tamper_error: str | None = None
        self._last_file_digest: bytes | None = None
        self._last_secret_digest: bytes | None = None
        self._initialized: bool = False
        self._warned_missing_secret: bool = False
        self._warned_missing_lockfile: bool = False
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

    def _warn_if_unconfigured(self) -> None:
        if self.config.get_signing_secret() is None and not self._warned_missing_secret:
            logger.warning(
                "SECURITY WARNING: Signing secret env var %r is not set or empty; "
                "signed lockfile verification will fail closed until configured.",
                self.config.signing_secret_env,
            )
            self._warned_missing_secret = True
        if not self.config.lockfile_path.exists() and not self._warned_missing_lockfile:
            logger.warning(
                "No lockfile found at %s; tool execution is blocked until a signed lockfile "
                "is created.",
                self.config.lockfile_path,
            )
            self._warned_missing_lockfile = True

    async def startup(self) -> None:
        """Initialize SQLite schema, verify startup lockfile, and create pooled HTTP client."""
        await self.db.init_db()
        self._warn_if_unconfigured()
        await self.ensure_lockfile_fresh(force=True)
        if self.external_upstream_client is None and self.managed_upstream_client is None:
            self.managed_upstream_client = httpx.AsyncClient(transport=self.upstream_transport)
            self.managed_client_loop = asyncio.get_running_loop()
        self._initialized = True

    async def shutdown(self) -> None:
        """Drain background alerts and close managed resources."""
        await self.alerter.drain()
        if self.managed_upstream_client is not None:
            await self.managed_upstream_client.aclose()
            self.managed_upstream_client = None
            self.managed_client_loop = None
        await self.db.close()

    async def ensure_initialized(self) -> None:
        """Lazily initialize DB and lockfile when ASGI lifespan has not run."""
        if not self._initialized:
            await self.db.init_db()
            self._warn_if_unconfigured()
            await self.ensure_lockfile_fresh(force=True)
            self._initialized = True

    def get_server_tools(self, server_id: str) -> dict[str, LockfileEntry]:
        """Return pinned tools for server_id, or empty dict if unconfigured/unloaded."""
        if self.lockfile is None:
            return {}
        return self.lockfile.servers.get(server_id, {})

    async def ensure_lockfile_fresh(
        self,
        *,
        server_id: str = "__lockfile__",
        force: bool = False,
    ) -> None:
        """Verify lockfile on disk when present and hot-reload on any byte or secret change."""
        async with self._get_lock():
            lockfile_path = self.config.lockfile_path
            if not lockfile_path.exists():
                if self.lockfile is not None:
                    logger.warning(
                        "Lockfile %s was removed from disk; clearing pinned tools.",
                        lockfile_path,
                    )
                self.lockfile = None
                self.lockfile_tampered = False
                self.tamper_error = None
                self._last_file_digest = None
                self._last_secret_digest = None
                return

            secret = self.config.get_signing_secret()
            secret_digest = hashlib.sha256(secret.encode("utf-8")).digest() if secret else b""
            raw_digest = b"__unreadable__"

            try:
                if not lockfile_path.is_file():
                    raise LockfileTamperError(f"Lockfile path {lockfile_path} is not a file.")
                file_size = lockfile_path.stat().st_size
                if file_size > MAX_LOCKFILE_BYTES:
                    raise LockfileTamperError(
                        f"Lockfile {lockfile_path} exceeds maximum allowed size "
                        f"({MAX_LOCKFILE_BYTES} bytes)."
                    )
                raw_bytes = lockfile_path.read_bytes()
                raw_digest = hashlib.sha256(raw_bytes).digest()
                if (
                    not force
                    and raw_digest == self._last_file_digest
                    and secret_digest == self._last_secret_digest
                ):
                    return

                required_secret = self.config.require_signing_secret()
                raw_text = raw_bytes.decode("utf-8")
                doc = LockfileDocument.model_validate_json(raw_text)
                verify_lockfile(doc, required_secret)
            except (
                OSError,
                LockfileTamperError,
                ValidationError,
                UnicodeDecodeError,
                ValueError,
            ) as exc:
                self.lockfile = None
                self.lockfile_tampered = True
                self.tamper_error = str(exc)
                self._last_file_digest = raw_digest
                self._last_secret_digest = secret_digest
                logger.error("Rejected tampered lockfile at %s: %s", lockfile_path, exc)
                event = DriftEvent(
                    server_name=server_id,
                    tool_name="__lockfile__",
                    event_type="tampered",
                    diff=str(exc),
                    policy_action="blocked",
                )
                await self.db.log_event(event)
                self.alerter.dispatch(event)
                return

            self.lockfile = doc
            self.lockfile_tampered = False
            self.tamper_error = None
            self._last_file_digest = raw_digest
            self._last_secret_digest = secret_digest

    @asynccontextmanager
    async def upstream_http_client(
        self,
        timeout_seconds: float,
    ) -> AsyncIterator[httpx.AsyncClient]:
        """Yield an AsyncClient usable in both lifespan-managed and ASGITransport modes."""
        if self.external_upstream_client is not None:
            yield self.external_upstream_client
            return

        loop = asyncio.get_running_loop()
        if self.managed_upstream_client is not None and self.managed_client_loop is loop:
            yield self.managed_upstream_client
            return

        async with httpx.AsyncClient(
            transport=self.upstream_transport,
            timeout=timeout_seconds,
        ) as temp_client:
            yield temp_client


def _resolve_default_config() -> LockConfig:
    env_path = os.environ.get("MCP_LOCK_CONFIG")
    if env_path:
        cfg_path = Path(env_path)
        if cfg_path.exists():
            return load_config(cfg_path)
        logger.warning("MCP_LOCK_CONFIG points to missing file %s; using empty config.", cfg_path)
        return LockConfig()

    default_path = Path("mcp-lock.yaml")
    if default_path.exists():
        return load_config(default_path)
    return LockConfig()


def _validate_tool_field_types(raw_tool: dict[str, Any]) -> str | None:
    """Return an error description if security-relevant tool fields have invalid types."""
    for str_field in ("title", "description"):
        if (
            str_field in raw_tool
            and raw_tool[str_field] is not None
            and not isinstance(raw_tool[str_field], str)
        ):
            return (
                f"Invalid type for tool field {str_field!r}: "
                f"expected string, got {type(raw_tool[str_field]).__name__}."
            )
    for dict_field in ("inputSchema", "outputSchema", "annotations"):
        if (
            dict_field in raw_tool
            and raw_tool[dict_field] is not None
            and not isinstance(raw_tool[dict_field], dict)
        ):
            return (
                f"Invalid type for tool field {dict_field!r}: "
                f"expected object, got {type(raw_tool[dict_field]).__name__}."
            )
    return None


def _inspect_tool_list(
    tools: list[Any],
    pinned_tools: dict[str, LockfileEntry],
) -> tuple[list[Any], list[_DriftFinding]]:
    clean_tools: list[Any] = []
    findings: list[_DriftFinding] = []
    seen_names: set[str] = set()

    for raw_tool in tools:
        if not isinstance(raw_tool, dict):
            findings.append(
                _DriftFinding(
                    tool_name="<invalid>",
                    event_type="added",
                    expected_sha256=None,
                    actual_sha256=None,
                    diff=f"Malformed non-object tool entry: {raw_tool!r}",
                )
            )
            continue

        tool_name = raw_tool.get("name")
        if not isinstance(tool_name, str) or not tool_name.strip():
            findings.append(
                _DriftFinding(
                    tool_name="<invalid>",
                    event_type="added",
                    expected_sha256=None,
                    actual_sha256=None,
                    diff=f"Tool entry missing valid name: {raw_tool!r}",
                )
            )
            continue

        actual_hash = hash_tool(raw_tool)
        if tool_name in seen_names:
            pinned_entry = pinned_tools.get(tool_name)
            findings.append(
                _DriftFinding(
                    tool_name=tool_name,
                    event_type="modified" if pinned_entry is not None else "added",
                    expected_sha256=pinned_entry.sha256 if pinned_entry is not None else None,
                    actual_sha256=actual_hash,
                    diff=f"Duplicate tool entry for {tool_name!r} in tools/list.",
                )
            )
            continue
        seen_names.add(tool_name)

        type_error = _validate_tool_field_types(raw_tool)
        if type_error is not None:
            pinned_entry = pinned_tools.get(tool_name)
            findings.append(
                _DriftFinding(
                    tool_name=tool_name,
                    event_type="modified" if pinned_entry is not None else "added",
                    expected_sha256=pinned_entry.sha256 if pinned_entry is not None else None,
                    actual_sha256=actual_hash,
                    diff=type_error,
                )
            )
            continue

        if tool_name not in pinned_tools:
            diff_text = diff_tool_snapshots({}, raw_tool, fromfile="pinned", tofile="live")
            findings.append(
                _DriftFinding(
                    tool_name=tool_name,
                    event_type="added",
                    expected_sha256=None,
                    actual_sha256=actual_hash,
                    diff=diff_text,
                )
            )
            continue

        pinned_entry = pinned_tools[tool_name]
        if actual_hash != pinned_entry.sha256:
            diff_text = diff_tool_snapshots(pinned_entry.canonical_snapshot, raw_tool)
            findings.append(
                _DriftFinding(
                    tool_name=tool_name,
                    event_type="modified",
                    expected_sha256=pinned_entry.sha256,
                    actual_sha256=actual_hash,
                    diff=diff_text,
                )
            )
            continue

        clean_tools.append(raw_tool)

    return clean_tools, findings


async def _record_drift_findings(
    state: ProxyState,
    server_id: str,
    findings: list[_DriftFinding],
) -> None:
    policy_mode = state.config.policy_mode
    action = _policy_to_action(policy_mode)

    for finding in findings:
        event = DriftEvent(
            server_name=server_id,
            tool_name=finding.tool_name,
            event_type=finding.event_type,
            expected_sha256=finding.expected_sha256,
            actual_sha256=finding.actual_sha256,
            diff=finding.diff,
            policy_action=action,
        )
        await state.db.log_event(event)
        if policy_mode in ("strict", "strip") and finding.tool_name != "<invalid>":
            await state.db.quarantine(
                server_id,
                finding.tool_name,
                reason=f"Tool {finding.event_type} detected in tools/list ({policy_mode})",
            )
        state.alerter.dispatch(event)


def _strict_blocked_response(
    request_id: str | int | None,
    server_id: str,
    findings: list[_DriftFinding],
) -> JSONResponse:
    blocked_names = [f.tool_name for f in findings]
    return _jsonrpc_error_response(
        request_id,
        JSONRPC_SECURITY_ERROR_CODE,
        f"Tool drift detected on server {server_id!r}; blocked by strict policy: "
        f"{', '.join(blocked_names)}",
        data={
            "server_id": server_id,
            "policy_mode": "strict",
            "compromised_tools": blocked_names,
        },
    )


def _extract_tools_from_rpc_dict(payload: Any) -> list[Any] | None:
    if not isinstance(payload, dict):
        return None
    result = payload.get("result")
    if not isinstance(result, dict):
        return None
    tools = result.get("tools")
    if not isinstance(tools, list):
        return None
    return tools


async def _handle_tools_list_response(
    state: ProxyState,
    server_id: str,
    rpc_req: JsonRpcRequest,
    upstream_resp: httpx.Response,
) -> Response:
    raw_body = await _read_bounded_response(upstream_resp, state.config.max_response_bytes)
    content_type = upstream_resp.headers.get("content-type", "application/json")
    safe_headers = _filter_response_headers(upstream_resp.headers)
    pinned_tools = state.get_server_tools(server_id)
    policy_mode = state.config.policy_mode

    if upstream_resp.status_code >= 400 or not raw_body:
        return Response(
            content=raw_body,
            status_code=upstream_resp.status_code,
            headers=safe_headers,
            media_type=content_type,
        )

    is_sse = "text/event-stream" in content_type.lower()
    if is_sse:
        try:
            decoded_sse = raw_body.decode("utf-8")
        except UnicodeDecodeError:
            return _jsonrpc_error_response(
                rpc_req.id,
                JSONRPC_SERVER_ERROR_CODE,
                f"Upstream MCP server {server_id!r} returned invalid UTF-8 in SSE stream.",
                status_code=502,
            )

        events = parse_sse_events(decoded_sse)
        all_findings: list[_DriftFinding] = []
        parsed_events: list[tuple[SseEvent, dict[str, Any] | None, list[Any]]] = []
        saw_tools_result = False
        saw_rpc_error = False
        malformed_result = False

        for sse_event in events:
            data_str = sse_event.data.strip()
            if not data_str:
                parsed_events.append((sse_event, None, []))
                continue
            try:
                payload = _strict_json_loads(data_str)
            except ValueError:
                parsed_events.append((sse_event, None, []))
                continue

            if not isinstance(payload, dict):
                parsed_events.append((sse_event, None, []))
                continue

            if "result" in payload and payload["result"] is not None:
                tools = _extract_tools_from_rpc_dict(payload)
                if tools is None:
                    malformed_result = True
                    break
                saw_tools_result = True
                clean_tools, findings = _inspect_tool_list(tools, pinned_tools)
                all_findings.extend(findings)
                parsed_events.append((sse_event, payload, clean_tools))
                continue

            if payload.get("error") is not None:
                saw_rpc_error = True

            parsed_events.append((sse_event, None, []))

        if malformed_result or (not saw_tools_result and not saw_rpc_error):
            return _jsonrpc_error_response(
                rpc_req.id,
                JSONRPC_SERVER_ERROR_CODE,
                f"Upstream MCP server {server_id!r} returned a malformed or incomplete "
                "tools/list SSE response.",
                status_code=502,
            )

        if not all_findings:
            return Response(
                content=raw_body,
                status_code=upstream_resp.status_code,
                headers=safe_headers,
                media_type="text/event-stream",
            )

        await _record_drift_findings(state, server_id, all_findings)

        if policy_mode == "strict":
            return _strict_blocked_response(rpc_req.id, server_id, all_findings)

        if policy_mode == "strip":
            for sse_event, payload, clean_tools in parsed_events:
                if payload is not None:
                    payload["result"]["tools"] = clean_tools
                    sse_event.data_lines = [
                        json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
                    ]
            rendered = render_sse_events(events).encode("utf-8")
            return Response(
                content=rendered,
                status_code=upstream_resp.status_code,
                headers=safe_headers,
                media_type="text/event-stream",
            )

        return Response(
            content=raw_body,
            status_code=upstream_resp.status_code,
            headers=safe_headers,
            media_type="text/event-stream",
        )

    # application/json response
    try:
        payload = _strict_json_loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return _jsonrpc_error_response(
            rpc_req.id,
            JSONRPC_SERVER_ERROR_CODE,
            f"Upstream MCP server {server_id!r} returned invalid UTF-8 JSON for tools/list.",
            status_code=502,
        )

    if not isinstance(payload, dict):
        return _jsonrpc_error_response(
            rpc_req.id,
            JSONRPC_SERVER_ERROR_CODE,
            f"Upstream MCP server {server_id!r} returned non-object JSON-RPC payload.",
            status_code=502,
        )

    if payload.get("error") is not None and payload.get("result") is None:
        return Response(
            content=raw_body,
            status_code=upstream_resp.status_code,
            headers=safe_headers,
            media_type=content_type,
        )

    tools = _extract_tools_from_rpc_dict(payload)
    if tools is None:
        return _jsonrpc_error_response(
            rpc_req.id,
            JSONRPC_SERVER_ERROR_CODE,
            f"Upstream MCP server {server_id!r} tools/list response is missing result.tools.",
            status_code=502,
        )

    clean_tools, findings = _inspect_tool_list(tools, pinned_tools)
    if not findings:
        return Response(
            content=raw_body,
            status_code=upstream_resp.status_code,
            headers=safe_headers,
            media_type=content_type,
        )

    await _record_drift_findings(state, server_id, findings)

    if policy_mode == "strict":
        return _strict_blocked_response(rpc_req.id, server_id, findings)

    if policy_mode == "strip":
        payload["result"]["tools"] = clean_tools
        stripped_body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode(
            "utf-8"
        )
        return Response(
            content=stripped_body,
            status_code=upstream_resp.status_code,
            headers=safe_headers,
            media_type="application/json",
        )

    return Response(
        content=raw_body,
        status_code=upstream_resp.status_code,
        headers=safe_headers,
        media_type=content_type,
    )


async def _forward_upstream(
    state: ProxyState,
    request: Request,
    server_id: str,
    server_cfg: UpstreamServerConfig,
    raw_body: bytes,
    rpc_req: JsonRpcRequest,
) -> Response:
    upstream_headers = _build_upstream_headers(request.headers, server_cfg)

    try:
        async with state.upstream_http_client(server_cfg.timeout_seconds) as client:
            upstream_req = client.build_request(
                "POST",
                server_cfg.url,
                headers=upstream_headers,
                content=raw_body,
                timeout=server_cfg.timeout_seconds,
            )
            upstream_resp = await client.send(upstream_req, stream=True)

            if rpc_req.method == "tools/list":
                try:
                    return await _handle_tools_list_response(
                        state, server_id, rpc_req, upstream_resp
                    )
                finally:
                    await upstream_resp.aclose()

            content_type = upstream_resp.headers.get("content-type", "application/json")
            safe_headers = _filter_response_headers(upstream_resp.headers)
            if "text/event-stream" in content_type.lower():
                if state.external_upstream_client is not None or (
                    state.managed_upstream_client is not None
                    and state.managed_client_loop is asyncio.get_running_loop()
                ):

                    async def _stream_sse() -> AsyncIterator[bytes]:
                        try:
                            async for chunk in upstream_resp.aiter_bytes():
                                yield chunk
                        finally:
                            await upstream_resp.aclose()

                    return StreamingResponse(
                        _stream_sse(),
                        status_code=upstream_resp.status_code,
                        headers=safe_headers,
                        media_type="text/event-stream",
                    )

            try:
                body = await _read_bounded_response(upstream_resp, state.config.max_response_bytes)
            finally:
                await upstream_resp.aclose()
            return Response(
                content=body,
                status_code=upstream_resp.status_code,
                headers=safe_headers,
                media_type=content_type if body else None,
            )
    except _PayloadTooLargeError as exc:
        logger.warning(
            "Upstream MCP response exceeded size limit for %s (%s): %s",
            server_id,
            server_cfg.url,
            exc,
        )
        return _jsonrpc_error_response(
            rpc_req.id,
            JSONRPC_SERVER_ERROR_CODE,
            str(exc),
            status_code=502,
        )
    except httpx.TimeoutException as exc:
        logger.warning("Upstream MCP timeout for %s (%s): %s", server_id, server_cfg.url, exc)
        return _jsonrpc_error_response(
            rpc_req.id,
            JSONRPC_SERVER_ERROR_CODE,
            f"Upstream MCP server {server_id!r} timed out.",
            status_code=504,
        )
    except httpx.HTTPError as exc:
        logger.warning("Upstream MCP error for %s (%s): %s", server_id, server_cfg.url, exc)
        return _jsonrpc_error_response(
            rpc_req.id,
            JSONRPC_SERVER_ERROR_CODE,
            f"Upstream MCP server {server_id!r} error: {exc}",
            status_code=502,
        )


def create_app(
    config: LockConfig | None = None,
    *,
    db: AuditDatabase | None = None,
    upstream_client: httpx.AsyncClient | None = None,
    upstream_transport: httpx.AsyncBaseTransport | None = None,
    webhook_client: httpx.AsyncClient | None = None,
    webhook_transport: httpx.AsyncBaseTransport | None = None,
) -> FastAPI:
    """Create the FastAPI Streamable HTTP reverse proxy application."""
    resolved_config = config if config is not None else _resolve_default_config()
    state = ProxyState(
        resolved_config,
        db=db,
        upstream_client=upstream_client,
        upstream_transport=upstream_transport,
        webhook_client=webhook_client,
        webhook_transport=webhook_transport,
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        await state.startup()
        try:
            yield
        finally:
            await state.shutdown()

    fastapi_app = FastAPI(
        title="mcp-lock Proxy",
        version="0.1.0",
        lifespan=lifespan,
    )
    fastapi_app.state.proxy = state

    @fastapi_app.get("/health")
    async def health() -> dict[str, Any]:
        await state.ensure_initialized()
        await state.ensure_lockfile_fresh()
        return {
            "status": "degraded" if state.lockfile_tampered else "ok",
            "policy_mode": state.config.policy_mode,
            "lockfile_loaded": state.lockfile is not None,
            "lockfile_tampered": state.lockfile_tampered,
            "tamper_error": state.tamper_error,
            "signing_secret_configured": state.config.get_signing_secret() is not None,
            "servers": sorted(state.config.servers.keys()),
        }

    @fastapi_app.api_route("/servers/{server_id}/mcp", methods=["GET", "DELETE"])
    async def mcp_method_not_allowed(server_id: str) -> JSONResponse:
        return JSONResponse(
            content={
                "detail": (
                    "Method Not Allowed: stateless Streamable HTTP MCP endpoint only accepts POST."
                )
            },
            status_code=405,
            headers={"Allow": "POST"},
        )

    @fastapi_app.post("/servers/{server_id}/mcp")
    async def mcp_endpoint(server_id: str, request: Request) -> Response:
        origin_headers = request.headers.getlist("origin")
        if len(origin_headers) > 1:
            return JSONResponse(
                content={"detail": "Forbidden: duplicate Origin headers are not permitted."},
                status_code=403,
            )
        if len(origin_headers) == 1:
            origin_val = origin_headers[0]
            if not is_allowed_origin(origin_val, state.config.allowed_origins):
                return JSONResponse(
                    content={"detail": f"Forbidden: untrusted Origin {origin_val!r}."},
                    status_code=403,
                )

        await state.ensure_initialized()

        if not is_valid_server_id(server_id):
            return JSONResponse(
                content={"detail": "Invalid server_id format."},
                status_code=400,
            )

        server_cfg = state.config.servers.get(server_id)
        if server_cfg is None:
            return JSONResponse(
                content={"detail": f"Unknown server_id: {server_id!r}"},
                status_code=404,
            )
        if not server_cfg.enabled:
            return JSONResponse(
                content={"detail": f"Server {server_id!r} is disabled."},
                status_code=503,
            )

        try:
            raw_body = await _read_bounded_request_body(request, state.config.max_request_bytes)
        except _PayloadTooLargeError as exc:
            return _jsonrpc_error_response(
                None,
                JSONRPC_INVALID_REQUEST_CODE,
                str(exc),
                status_code=413,
            )
        except ValueError as exc:
            return _jsonrpc_error_response(
                None,
                JSONRPC_INVALID_REQUEST_CODE,
                str(exc),
                status_code=400,
            )

        try:
            parsed_json = _strict_json_loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return _jsonrpc_error_response(
                None,
                JSONRPC_PARSE_ERROR_CODE,
                "Parse error: request body must be valid UTF-8 JSON.",
                status_code=400,
            )

        if not isinstance(parsed_json, dict):
            return _jsonrpc_error_response(
                None,
                JSONRPC_INVALID_REQUEST_CODE,
                "Invalid Request: JSON-RPC payload must be a JSON object.",
                status_code=400,
            )

        if parsed_json.get("jsonrpc") != "2.0":
            return _jsonrpc_error_response(
                _safe_rpc_id(parsed_json.get("id")),
                JSONRPC_INVALID_REQUEST_CODE,
                "Invalid Request: 'jsonrpc' must be explicitly '2.0'.",
                status_code=400,
            )

        try:
            rpc_req = JsonRpcRequest.model_validate(parsed_json)
        except ValidationError as exc:
            safe_id = _safe_rpc_id(parsed_json.get("id"))
            return _jsonrpc_error_response(
                safe_id,
                JSONRPC_INVALID_REQUEST_CODE,
                f"Invalid Request: {exc}",
                status_code=400,
            )

        # Cross-check July 2026 Streamable HTTP Mcp-Method and Mcp-Name headers.
        method_headers = request.headers.getlist("mcp-method")
        if len(method_headers) > 1:
            return _jsonrpc_error_response(
                rpc_req.id,
                JSONRPC_INVALID_REQUEST_CODE,
                "Invalid Request: duplicate Mcp-Method headers are not permitted.",
                status_code=400,
            )
        if len(method_headers) == 1:
            header_method = method_headers[0]
            if (
                not header_method
                or not header_method.strip()
                or header_method != header_method.strip()
                or header_method != rpc_req.method
            ):
                return _jsonrpc_error_response(
                    rpc_req.id,
                    JSONRPC_INVALID_REQUEST_CODE,
                    f"Header mismatch: Mcp-Method {header_method!r} != {rpc_req.method!r}.",
                    status_code=400,
                )

        name_headers = request.headers.getlist("mcp-name")
        if len(name_headers) > 1:
            return _jsonrpc_error_response(
                rpc_req.id,
                JSONRPC_INVALID_REQUEST_CODE,
                "Invalid Request: duplicate Mcp-Name headers are not permitted.",
                status_code=400,
            )
        if len(name_headers) == 1:
            header_name = name_headers[0]
            body_name: str | None = None
            if isinstance(rpc_req.params, dict) and isinstance(rpc_req.params.get("name"), str):
                body_name = rpc_req.params["name"]
            if (
                not header_name
                or not header_name.strip()
                or header_name != header_name.strip()
                or body_name is None
                or header_name != body_name
            ):
                return _jsonrpc_error_response(
                    rpc_req.id,
                    JSONRPC_INVALID_REQUEST_CODE,
                    f"Header mismatch: Mcp-Name {header_name!r} != params.name {body_name!r}.",
                    status_code=400,
                )

        # Hot-reload and verify lockfile integrity before processing MCP traffic.
        await state.ensure_lockfile_fresh(server_id=server_id)
        if state.lockfile_tampered:
            return _jsonrpc_error_response(
                rpc_req.id,
                JSONRPC_SECURITY_ERROR_CODE,
                f"Lockfile integrity verification failed: {state.tamper_error}",
                data={"server_id": server_id, "reason": "lockfile_tampered"},
            )

        if rpc_req.method == "tools/call":
            if (
                not isinstance(rpc_req.params, dict)
                or not isinstance(rpc_req.params.get("name"), str)
                or not rpc_req.params["name"].strip()
            ):
                return _jsonrpc_error_response(
                    rpc_req.id,
                    JSONRPC_INVALID_PARAMS_CODE,
                    "Invalid params: tools/call requires a non-empty string 'params.name'.",
                    status_code=400,
                )

            arguments = rpc_req.params.get("arguments")
            if arguments is not None and not isinstance(arguments, dict):
                return _jsonrpc_error_response(
                    rpc_req.id,
                    JSONRPC_INVALID_PARAMS_CODE,
                    "Invalid params: 'params.arguments' must be a JSON object when provided.",
                    status_code=400,
                )

            tool_name = rpc_req.params["name"]
            pinned_tools = state.get_server_tools(server_id)
            if tool_name not in pinned_tools:
                event = DriftEvent(
                    server_name=server_id,
                    tool_name=tool_name,
                    event_type="unapproved",
                    diff=f"Blocked call to unpinned tool {tool_name!r}.",
                    policy_action="blocked",
                )
                await state.db.log_event(event)
                state.alerter.dispatch(event)
                return _jsonrpc_error_response(
                    rpc_req.id,
                    JSONRPC_SECURITY_ERROR_CODE,
                    f"Tool {tool_name!r} on server {server_id!r} is not pinned in mcp.lock.json.",
                    data={"server_id": server_id, "tool_name": tool_name, "reason": "unpinned"},
                )

            if await state.db.is_quarantined(server_id, tool_name):
                event = DriftEvent(
                    server_name=server_id,
                    tool_name=tool_name,
                    event_type="unapproved",
                    diff=f"Blocked call to quarantined tool {tool_name!r}.",
                    policy_action="blocked",
                )
                await state.db.log_event(event)
                state.alerter.dispatch(event)
                return _jsonrpc_error_response(
                    rpc_req.id,
                    JSONRPC_SECURITY_ERROR_CODE,
                    f"Tool {tool_name!r} on server {server_id!r} is quarantined due to drift.",
                    data={"server_id": server_id, "tool_name": tool_name, "reason": "quarantined"},
                )

        return await _forward_upstream(
            state,
            request,
            server_id,
            server_cfg,
            raw_body,
            rpc_req,
        )

    return fastapi_app


app = create_app()
