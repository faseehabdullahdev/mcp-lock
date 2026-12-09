"""Typer + Rich developer CLI for mcp-lock."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated, Any

import httpx
import typer
import uvicorn
from pydantic import ValidationError
from rich.console import Console
from rich.panel import Panel
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

from mcp_lock import __version__
from mcp_lock.canonical import diff_tool_snapshots, hash_tool
from mcp_lock.config import (
    DEFAULT_MAX_RESPONSE_BYTES,
    LockConfig,
    UpstreamServerConfig,
    load_config,
)
from mcp_lock.db import AuditDatabase
from mcp_lock.lockfile import (
    LockfileTamperError,
    build_lockfile_entry,
    load_lockfile,
    save_lockfile,
)
from mcp_lock.models import LockfileDocument, LockfileEntry, is_valid_server_id
from mcp_lock.proxy import create_app, parse_sse_events

app = typer.Typer(
    name="mcp-lock",
    help="Cryptographic tool-pinning lockfile and Streamable HTTP security proxy for MCP.",
    no_args_is_help=True,
)


class CliError(Exception):
    """Domain error raised during CLI operations with a user-facing message."""


def _get_console() -> Console:
    """Create a Rich Console bound to current stdout (safe for Typer CliRunner)."""
    return Console(soft_wrap=True)


def _fail(console: Console, message: str) -> typer.Exit:
    """Print a styled error panel and return a non-zero Typer Exit."""
    console.print(Panel(Text(message, style="bold red"), title="Error", border_style="red"))
    return typer.Exit(code=1)


def _load_cli_config(config_path: Path) -> LockConfig:
    """Load and validate mcp-lock.yaml or raise CliError."""
    if not config_path.exists():
        raise CliError(f"Configuration file not found: {config_path}")
    try:
        return load_config(config_path)
    except (OSError, ValueError, ValidationError) as exc:
        raise CliError(f"Failed to load configuration from {config_path}: {exc}") from exc


def _require_secret(cfg: LockConfig) -> str:
    """Return configured HMAC signing secret or raise CliError."""
    try:
        return cfg.require_signing_secret()
    except ValueError as exc:
        raise CliError(
            f"{exc} Set {cfg.signing_secret_env} in your environment before running this command."
        ) from exc


def _extract_tools_from_rpc_payload(server_id: str, payload: Any) -> list[dict[str, Any]] | None:
    """Extract and validate the tools list from a JSON-RPC 2.0 response payload."""
    if not isinstance(payload, dict):
        return None
    if payload.get("error") is not None:
        err = payload["error"]
        if isinstance(err, dict):
            code = err.get("code", "unknown")
            msg = err.get("message", "Unknown JSON-RPC error")
            raise CliError(f"Server {server_id!r} returned JSON-RPC error {code}: {msg}")
        raise CliError(f"Server {server_id!r} returned JSON-RPC error: {err}")

    result = payload.get("result")
    if not isinstance(result, dict):
        return None
    tools = result.get("tools")
    if not isinstance(tools, list):
        return None

    validated: list[dict[str, Any]] = []
    seen_names: set[str] = set()
    for item in tools:
        if not isinstance(item, dict):
            raise CliError(f"Server {server_id!r} returned non-object tool entry: {item!r}")
        name = item.get("name")
        if not isinstance(name, str) or not name.strip():
            raise CliError(f"Server {server_id!r} returned tool entry missing valid name: {item!r}")
        if name in seen_names:
            raise CliError(f"Server {server_id!r} returned duplicate tool entry {name!r}.")
        seen_names.add(name)
        for str_field in ("title", "description"):
            if (
                str_field in item
                and item[str_field] is not None
                and not isinstance(item[str_field], str)
            ):
                raise CliError(
                    f"Server {server_id!r} tool {name!r} has invalid {str_field!r} type."
                )
        for dict_field in ("inputSchema", "outputSchema", "annotations"):
            if (
                dict_field in item
                and item[dict_field] is not None
                and not isinstance(item[dict_field], dict)
            ):
                raise CliError(
                    f"Server {server_id!r} tool {name!r} has invalid {dict_field!r} type."
                )
        validated.append(item)
    return validated


def _read_bounded_cli_response(
    server_id: str,
    response: httpx.Response,
    max_bytes: int,
) -> bytes:
    """Read a streamed httpx response up to max_bytes."""
    raw_len = response.headers.get("content-length")
    if raw_len is not None:
        try:
            declared_len = int(raw_len.strip())
        except ValueError:
            declared_len = -1
        if declared_len > max_bytes:
            raise CliError(
                f"Upstream server {server_id!r} response too large "
                f"({declared_len} bytes exceeds {max_bytes} byte limit)."
            )

    buf = bytearray()
    for chunk in response.iter_bytes():
        if not chunk:
            continue
        buf.extend(chunk)
        if len(buf) > max_bytes:
            raise CliError(
                f"Upstream server {server_id!r} response exceeded maximum allowed size "
                f"({max_bytes} bytes)."
            )
    return bytes(buf)


def fetch_tools_list(
    server_id: str,
    server_cfg: UpstreamServerConfig,
    *,
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
) -> list[dict[str, Any]]:
    """Query an upstream MCP server's tools/list endpoint (JSON or SSE)."""
    request_headers = {
        "content-type": "application/json",
        "accept": "application/json, text/event-stream",
        "mcp-method": "tools/list",
        **server_cfg.headers,
    }
    request_payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list",
        "params": {},
    }

    try:
        with httpx.Client(timeout=server_cfg.timeout_seconds) as client:
            with client.stream(
                "POST",
                server_cfg.url,
                headers=request_headers,
                json=request_payload,
            ) as response:
                status_code = response.status_code
                content_type = response.headers.get("content-type", "application/json").lower()
                if status_code >= 400:
                    snippet_bytes = _read_bounded_cli_response(server_id, response, 4096)
                    snippet = snippet_bytes.decode("utf-8", errors="replace")[:300]
                    raise CliError(
                        f"Upstream server {server_id!r} returned HTTP {status_code}: {snippet}"
                    )
                raw_bytes = _read_bounded_cli_response(server_id, response, max_response_bytes)
    except httpx.HTTPError as exc:
        raise CliError(
            f"Failed to query upstream server {server_id!r} ({server_cfg.url}): {exc}"
        ) from exc

    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CliError(f"Upstream server {server_id!r} returned invalid UTF-8: {exc}") from exc

    if "text/event-stream" in content_type:
        events = parse_sse_events(raw_text)
        for sse_event in events:
            data_str = sse_event.data.strip()
            if not data_str:
                continue
            try:
                payload = json.loads(data_str)
            except ValueError:
                continue
            tools = _extract_tools_from_rpc_payload(server_id, payload)
            if tools is not None:
                return tools
        raise CliError(
            f"Upstream server {server_id!r} returned an SSE stream without a valid "
            "tools/list JSON-RPC result."
        )

    try:
        payload = json.loads(raw_text)
    except ValueError as exc:
        raise CliError(f"Upstream server {server_id!r} returned invalid JSON: {exc}") from exc

    tools = _extract_tools_from_rpc_payload(server_id, payload)
    if tools is None:
        raise CliError(f"Upstream server {server_id!r} response is missing result.tools array.")
    return tools


def format_colored_diff(diff_text: str) -> Text:
    """Render a unified diff string as color-coded Rich Text."""
    rendered = Text()
    lines = diff_text.splitlines()
    for idx, line in enumerate(lines):
        if line.startswith(("---", "+++")):
            style = "bold cyan"
        elif line.startswith("@@"):
            style = "magenta"
        elif line.startswith("+"):
            style = "bold green"
        elif line.startswith("-"):
            style = "bold red"
        else:
            style = "dim"
        rendered.append(line, style=style)
        if idx < len(lines) - 1:
            rendered.append("\n")
    return rendered


def _short_hash(digest: str | None) -> str:
    if not digest:
        return "-"
    return f"{digest[:12]}..."


@app.callback(invoke_without_command=True)
def main(
    version: Annotated[
        bool,
        typer.Option("--version", "-V", help="Show mcp-lock version and exit."),
    ] = False,
) -> None:
    """Cryptographic tool-pinning lockfile and Streamable HTTP security proxy for MCP."""
    if version:
        _get_console().print(f"mcp-lock {__version__}")
        raise typer.Exit()


@app.command()
def snapshot(
    config: Annotated[
        Path,
        typer.Option("--config", "-c", help="Path to mcp-lock.yaml configuration file."),
    ] = Path("mcp-lock.yaml"),
) -> None:
    """Fetch tools/list from configured MCP servers and write a signed mcp.lock.json."""
    console = _get_console()
    try:
        cfg = _load_cli_config(config)
        secret = _require_secret(cfg)

        servers_map: dict[str, dict[str, LockfileEntry]] = {}
        table = Table(title="MCP Lockfile Snapshot", show_lines=False)
        table.add_column("Server", style="cyan", no_wrap=True)
        table.add_column("Tool", style="bold")
        table.add_column("SHA-256", style="green", no_wrap=True)
        table.add_column("Status", style="green", no_wrap=True)

        total_tools = 0
        for server_id, server_cfg in cfg.servers.items():
            if not server_cfg.enabled:
                table.add_row(server_id, "-", "-", "[dim]DISABLED[/dim]")
                continue

            tools = fetch_tools_list(
                server_id, server_cfg, max_response_bytes=cfg.max_response_bytes
            )
            entries: dict[str, LockfileEntry] = {}
            for raw_tool in tools:
                tool_name = str(raw_tool["name"])
                entry = build_lockfile_entry(raw_tool)
                entries[tool_name] = entry
                table.add_row(
                    server_id,
                    tool_name,
                    _short_hash(entry.sha256),
                    "[green]PINNED[/green]",
                )
                total_tools += 1

            if not tools:
                table.add_row(server_id, "-", "-", "[yellow]NO TOOLS[/yellow]")
            servers_map[server_id] = entries

        doc = LockfileDocument(version=1, servers=servers_map)
        saved = save_lockfile(doc, cfg.lockfile_path, secret=secret)
    except CliError as exc:
        raise _fail(console, str(exc)) from exc

    console.print(table)
    sig_preview = _short_hash(saved.signature)
    console.print(
        Panel(
            f"Pinned [bold]{total_tools}[/bold] tool(s) across "
            f"[bold]{len(servers_map)}[/bold] active server(s).\n"
            f"Lockfile: [cyan]{cfg.lockfile_path}[/cyan]\n"
            f"HMAC-SHA256 Signature: [green]{sig_preview}[/green]",
            title="Snapshot Complete",
            border_style="green",
        )
    )


@app.command()
def verify(
    config: Annotated[
        Path,
        typer.Option("--config", "-c", help="Path to mcp-lock.yaml configuration file."),
    ] = Path("mcp-lock.yaml"),
) -> None:
    """Verify live upstream tools/list against signed mcp.lock.json (CI/CD ready)."""
    console = _get_console()
    try:
        cfg = _load_cli_config(config)
        secret = _require_secret(cfg)

        if not cfg.lockfile_path.exists():
            raise CliError(
                f"Lockfile not found at {cfg.lockfile_path}. Run `mcp-lock snapshot` first."
            )

        try:
            lockfile = load_lockfile(cfg.lockfile_path, secret=secret, verify=True)
        except (LockfileTamperError, OSError, ValueError) as exc:
            raise CliError(f"Lockfile verification failed for {cfg.lockfile_path}: {exc}") from exc

        table = Table(title="MCP Lockfile Verification", show_lines=False)
        table.add_column("Server", style="cyan", no_wrap=True)
        table.add_column("Tool", style="bold")
        table.add_column("Status", no_wrap=True)
        table.add_column("Pinned SHA-256", no_wrap=True)
        table.add_column("Live SHA-256", no_wrap=True)

        diff_panels: list[tuple[str, str, str, str]] = []
        has_mismatch = False

        for server_id, server_cfg in cfg.servers.items():
            if not server_cfg.enabled:
                table.add_row(server_id, "-", "[dim]DISABLED[/dim]", "-", "-")
                continue

            live_tools = fetch_tools_list(
                server_id, server_cfg, max_response_bytes=cfg.max_response_bytes
            )
            pinned_tools = lockfile.servers.get(server_id, {})
            live_by_name: dict[str, dict[str, Any]] = {}

            for raw_tool in live_tools:
                tool_name = str(raw_tool["name"])
                live_by_name[tool_name] = raw_tool
                actual_hash = hash_tool(raw_tool)

                if tool_name not in pinned_tools:
                    has_mismatch = True
                    diff_text = diff_tool_snapshots(
                        {},
                        raw_tool,
                        fromfile=f"pinned/{server_id}/{tool_name}",
                        tofile=f"live/{server_id}/{tool_name}",
                    )
                    diff_panels.append((server_id, tool_name, "ADDED", diff_text))
                    table.add_row(
                        server_id,
                        tool_name,
                        "[yellow]ADDED[/yellow]",
                        "-",
                        _short_hash(actual_hash),
                    )
                else:
                    pinned_entry = pinned_tools[tool_name]
                    if actual_hash != pinned_entry.sha256:
                        has_mismatch = True
                        diff_text = diff_tool_snapshots(
                            pinned_entry.canonical_snapshot,
                            raw_tool,
                            fromfile=f"pinned/{server_id}/{tool_name}",
                            tofile=f"live/{server_id}/{tool_name}",
                        )
                        diff_panels.append((server_id, tool_name, "MODIFIED", diff_text))
                        table.add_row(
                            server_id,
                            tool_name,
                            "[bold red]DRIFTED[/bold red]",
                            _short_hash(pinned_entry.sha256),
                            _short_hash(actual_hash),
                        )
                    else:
                        table.add_row(
                            server_id,
                            tool_name,
                            "[green]CLEAN[/green]",
                            _short_hash(pinned_entry.sha256),
                            _short_hash(actual_hash),
                        )

            for tool_name, pinned_entry in pinned_tools.items():
                if tool_name not in live_by_name:
                    has_mismatch = True
                    diff_text = diff_tool_snapshots(
                        pinned_entry.canonical_snapshot,
                        {},
                        fromfile=f"pinned/{server_id}/{tool_name}",
                        tofile=f"live/{server_id}/{tool_name}",
                    )
                    diff_panels.append((server_id, tool_name, "MISSING", diff_text))
                    table.add_row(
                        server_id,
                        tool_name,
                        "[bold red]MISSING[/bold red]",
                        _short_hash(pinned_entry.sha256),
                        "-",
                    )

        for server_id, pinned_tools in lockfile.servers.items():
            if server_id not in cfg.servers:
                for tool_name, pinned_entry in pinned_tools.items():
                    has_mismatch = True
                    diff_text = diff_tool_snapshots(
                        pinned_entry.canonical_snapshot,
                        {},
                        fromfile=f"pinned/{server_id}/{tool_name}",
                        tofile=f"live/{server_id}/{tool_name}",
                    )
                    diff_panels.append((server_id, tool_name, "MISSING SERVER", diff_text))
                    table.add_row(
                        server_id,
                        tool_name,
                        "[bold red]MISSING SERVER[/bold red]",
                        _short_hash(pinned_entry.sha256),
                        "-",
                    )
    except CliError as exc:
        raise _fail(console, str(exc)) from exc

    console.print(table)
    for server_id, tool_name, status, diff_text in diff_panels:
        style = "red" if status != "ADDED" else "yellow"
        console.print(
            Rule(f"[bold {style}]{server_id}/{tool_name} ({status})[/bold {style}]", style=style)
        )
        console.print(format_colored_diff(diff_text))

    if has_mismatch:
        console.print(
            Panel(
                Text(
                    f"Verification failed: {len(diff_panels)} tool mismatch(es) detected.",
                    style="bold red",
                ),
                title="Verification Failed",
                border_style="red",
            )
        )
        raise typer.Exit(code=1)

    console.print("[bold green]All pinned tools verified cleanly against upstream.[/bold green]")


@app.command()
def diff(
    db: Annotated[
        Path,
        typer.Option("--db", help="Path to the SQLite audit database."),
    ] = Path("mcp_lock.db"),
    limit: Annotated[
        int,
        typer.Option("--limit", "-n", min=1, help="Maximum number of recent events to display."),
    ] = 20,
    server: Annotated[
        str | None,
        typer.Option("--server", "-s", help="Filter events and quarantined tools by server ID."),
    ] = None,
) -> None:
    """Display recent drift/quarantine events and stored diffs from SQLite."""
    console = _get_console()
    if not db.exists():
        console.print(
            Panel(
                f"No audit database found at [cyan]{db}[/cyan]. No drift events recorded.",
                title="Audit History",
                border_style="blue",
            )
        )
        return

    audit_db = AuditDatabase(db)
    quarantined = audit_db.list_quarantined_sync(server_id=server)
    events = audit_db.list_events_sync(limit=limit, server_id=server)

    if quarantined:
        q_table = Table(title="Quarantined Tools", show_lines=False)
        q_table.add_column("Server", style="cyan", no_wrap=True)
        q_table.add_column("Tool", style="bold red")
        q_table.add_column("Quarantined At", no_wrap=True)
        q_table.add_column("Reason")
        for item in quarantined:
            q_table.add_row(
                item.server_id,
                item.tool_name,
                item.quarantined_at.isoformat(),
                item.reason or "-",
            )
        console.print(q_table)
    else:
        console.print("[dim]No tools currently quarantined.[/dim]")

    if not events:
        console.print(
            Panel(
                "No drift or policy enforcement events recorded.",
                title="Recent Drift Events",
                border_style="blue",
            )
        )
        return

    e_table = Table(title=f"Recent Drift Events (showing {len(events)})", show_lines=False)
    e_table.add_column("ID", justify="right", no_wrap=True)
    e_table.add_column("Timestamp", no_wrap=True)
    e_table.add_column("Server", style="cyan", no_wrap=True)
    e_table.add_column("Tool", style="bold")
    e_table.add_column("Event", style="yellow", no_wrap=True)
    e_table.add_column("Action", style="red", no_wrap=True)
    e_table.add_column("Expected", no_wrap=True)
    e_table.add_column("Actual", no_wrap=True)

    for event in events:
        e_table.add_row(
            str(event.id or "-"),
            event.detected_at.isoformat(),
            event.server_name,
            event.tool_name,
            event.event_type,
            event.policy_action,
            _short_hash(event.expected_sha256),
            _short_hash(event.actual_sha256),
        )
    console.print(e_table)

    for event in events:
        if event.diff and event.diff.strip():
            console.print(
                Rule(
                    f"[bold yellow]Event #{event.id}: {event.server_name}/{event.tool_name} "
                    f"({event.event_type} / {event.policy_action})[/bold yellow]",
                    style="yellow",
                )
            )
            console.print(format_colored_diff(event.diff))


@app.command()
def approve(
    server_id: Annotated[str, typer.Argument(help="Logical server ID from mcp-lock.yaml.")],
    tool_name: Annotated[str, typer.Argument(help="Tool name to re-pin from upstream.")],
    config: Annotated[
        Path,
        typer.Option("--config", "-c", help="Path to mcp-lock.yaml configuration file."),
    ] = Path("mcp-lock.yaml"),
) -> None:
    """Re-pin an updated tool from upstream, re-sign mcp.lock.json, and clear quarantine."""
    console = _get_console()
    try:
        if not is_valid_server_id(server_id):
            raise CliError(f"Invalid server_id format: {server_id!r}.")
        cfg = _load_cli_config(config)
        if server_id not in cfg.servers:
            raise CliError(f"Unknown server_id {server_id!r} in {config}.")

        secret = _require_secret(cfg)
        server_cfg = cfg.servers[server_id]

        if cfg.lockfile_path.exists():
            try:
                doc = load_lockfile(cfg.lockfile_path, secret=secret, verify=True)
            except (LockfileTamperError, OSError, ValueError) as exc:
                raise CliError(
                    f"Cannot update lockfile {cfg.lockfile_path}: "
                    f"existing signature invalid ({exc})"
                ) from exc
        else:
            doc = LockfileDocument(version=1, servers={})

        tools = fetch_tools_list(server_id, server_cfg, max_response_bytes=cfg.max_response_bytes)
        matching = next((t for t in tools if t.get("name") == tool_name), None)
        if matching is None:
            raise CliError(f"Tool {tool_name!r} was not returned by upstream server {server_id!r}.")

        server_entries = doc.servers.setdefault(server_id, {})
        previous_entry = server_entries.get(tool_name)
        new_entry = build_lockfile_entry(matching)
        server_entries[tool_name] = new_entry

        saved = save_lockfile(doc, cfg.lockfile_path, secret=secret)
        audit_db = AuditDatabase(cfg.sqlite_path)
        cleared = audit_db.clear_quarantine_sync(server_id, tool_name)
    except CliError as exc:
        raise _fail(console, str(exc)) from exc

    previous_hash = _short_hash(previous_entry.sha256) if previous_entry else "none (newly pinned)"
    console.print(
        Panel(
            f"Server: [cyan]{server_id}[/cyan]\n"
            f"Tool: [bold]{tool_name}[/bold]\n"
            f"Previous SHA-256: {previous_hash}\n"
            f"Approved SHA-256: [green]{new_entry.sha256}[/green]\n"
            f"Lockfile Re-signed: [cyan]{cfg.lockfile_path}[/cyan] "
            f"(sig={_short_hash(saved.signature)})\n"
            f"Quarantine Cleared: [bold]{'Yes' if cleared else 'No active quarantine'}[/bold]",
            title="Tool Approved & Re-Pinned",
            border_style="green",
        )
    )


@app.command()
def serve(
    config: Annotated[
        Path,
        typer.Option("--config", "-c", help="Path to mcp-lock.yaml configuration file."),
    ] = Path("mcp-lock.yaml"),
    host: Annotated[
        str,
        typer.Option("--host", help="Host address to bind the proxy server."),
    ] = "0.0.0.0",
    port: Annotated[
        int,
        typer.Option("--port", "-p", min=1, max=65535, help="Port to bind the proxy server."),
    ] = 8080,
) -> None:
    """Launch the FastAPI Streamable HTTP mcp-lock proxy via Uvicorn."""
    console = _get_console()
    try:
        cfg = _load_cli_config(config)
    except CliError as exc:
        raise _fail(console, str(exc)) from exc

    servers_summary = ", ".join(sorted(cfg.servers.keys())) if cfg.servers else "(none)"
    console.print(
        Panel(
            f"Listening on: [cyan]http://{host}:{port}[/cyan]\n"
            f"Policy Mode: [bold]{cfg.policy_mode}[/bold]\n"
            f"Lockfile: [cyan]{cfg.lockfile_path}[/cyan]\n"
            f"SQLite DB: [cyan]{cfg.sqlite_path}[/cyan]\n"
            f"Servers: [bold]{servers_summary}[/bold]",
            title="Starting mcp-lock Proxy",
            border_style="cyan",
        )
    )
    if cfg.get_signing_secret() is None:
        console.print(
            Panel(
                Text(
                    f"Signing secret environment variable {cfg.signing_secret_env!r} is not set "
                    "or empty. Lockfile verification will fail closed until configured.",
                    style="bold yellow",
                ),
                title="Security Warning",
                border_style="yellow",
            )
        )
    if not cfg.lockfile_path.exists():
        console.print(
            Panel(
                Text(
                    f"Lockfile {cfg.lockfile_path} does not exist yet. Tool calls will be "
                    "blocked until `mcp-lock snapshot` writes a signed lockfile.",
                    style="bold yellow",
                ),
                title="Lockfile Missing",
                border_style="yellow",
            )
        )
    fastapi_app = create_app(cfg)
    uvicorn.run(fastapi_app, host=host, port=port)
